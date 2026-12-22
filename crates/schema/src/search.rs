//! Search keys for full-text search (design §14.2 B6): what makes a search in Nepali or Hindi find a word in
//! Devanagari or in Latin letters, whichever it was written in. Devices index them next to the text (the store's
//! FTS5 index, `teisync_search_keys`), and the server's search reads the same keys, so both find the same records.
//!
//! A word's **key** is a loose phonetic spelling in ASCII, made the same way from Devanagari and from Latin:
//!
//! - Devanagari letters map to Latin ones (क k, ख k, च c, श s, व b…), the inherent vowel of a consonant included, and
//!   a nukta letter to its base (क़ k, ज़ j, ड़ d, फ़ p);
//! - Latin letters are folded first: case, diacritics (ā a, ṭ t, ś s, ñ n…), aspirates (kh k, th t, sh s, ch c), and
//!   letters Indic words are typed with in more than one way (v and w b, f p, z j, q k, x ks, a lone c k or s);
//! - retroflex and dental letters are one (ट and त both t), so are the sibilants (श ष स s);
//! - the vowel a (short, long and inherent) is left out, so spellings that drop a silent one still match; the other
//!   vowels fold into two classes, `i` (i, ī, e, ai) and `u` (u, ū, o, au); ऋ is `ri`;
//! - nasals that only colour the next sound go: anusvara and chandrabindu, an n before a consonant, an m before p or b;
//! - a letter written twice in a row (पक्का, accha) counts once.
//!
//! So "काठमाडौं" and "kathmandu" both key to `ktmdu`, "नमस्ते" and "namaste" to `nmsti`, "हिन्दी" and "hindi" to
//! `hidi`. A word ending in anusvara, or in a vowel and n, is also keyed with and without the final n, so "हैं" and
//! "hain" meet. Keys are loose by design: short words can share one. Ranking puts words matched as written first,
//! and keys shorter than two letters aren't used.
//!
//! **Keys bridge scripts; they don't loosen Latin text.** Keys are kept apart by the [`Script`] of the word they come
//! from. A word typed in Latin letters is matched against the keys of Devanagari words only, so "cat" never finds
//! "act" (both key to `kt`), while "kathmandu" finds "काठमाडौं". A word typed in Devanagari is matched against the keys
//! of both, so it finds the romanised form and the Devanagari one with another vowel sign, nukta or nasal.
//!
//! The rules are versioned ([`KEYS_VERSION`]): a device rebuilds its index when they change.

/// Bumped whenever the keys of some word change: devices rebuild their search indexes then.
pub const KEYS_VERSION: u32 = 1;

/// Bumped whenever the server's terms of some record change ([`server_terms`]): servers rebuild their index then.
const SERVER_FORMAT: u32 = 1;

/// The shortest key used: one letter would match too much.
const MIN_KEY: usize = 2;

/// One sound of a word, as the key sees it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Phone {
    /// A consonant, as its key letter.
    C(u8),
    /// A vowel of class `a` (left out of the key).
    A,
    /// A vowel of class `i` or `u`, as its key letter.
    V(u8),
}

/// The words of `text`: runs of letters, digits and the marks inside them (Devanagari vowel signs, virama, nasal
/// signs; Latin combining accents), with the zero-width joiners Devanagari uses.
pub fn words(text: &str) -> impl Iterator<Item = &str> {
    text.split(|c: char| !in_word(c)).filter(|w| !w.is_empty())
}

/// Whether `c` belongs to a word ([`words`]).
pub fn in_word(c: char) -> bool {
    c.is_alphanumeric() || is_mark(c) || c == '\u{200C}' || c == '\u{200D}'
}

/// Combining marks the key reads: Devanagari signs, and Latin combining accents.
fn is_mark(c: char) -> bool {
    matches!(c, '\u{0300}'..='\u{036F}' | '\u{0900}'..='\u{0903}' | '\u{093A}'..='\u{094F}' | '\u{0951}'..='\u{0957}' | '\u{0962}' | '\u{0963}')
}

fn is_devanagari(c: char) -> bool {
    ('\u{0900}'..='\u{097F}').contains(&c)
}

/// The script a word is written in, as far as keys go.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Script {
    /// It has a Devanagari letter or sign.
    Devanagari,
    /// It has Latin letters and no Devanagari.
    Latin,
}

/// The script of `word`; `None` for a word with neither Devanagari nor Latin letters (digits, other scripts), which
/// has no key.
pub fn script(word: &str) -> Option<Script> {
    if word.chars().any(is_devanagari) {
        Some(Script::Devanagari)
    } else if word.chars().flat_map(char::to_lowercase).any(|c| fold_latin(c).is_some_and(|f| !f.is_empty())) {
        Some(Script::Latin)
    } else {
        None
    }
}

/// The keys of every word of `texts` written in `script`, separated by spaces: what the store indexes next to the
/// text, one column per script.
pub fn index_keys<'a>(of: Script, texts: impl IntoIterator<Item = &'a str>) -> String {
    let mut out = String::new();
    for text in texts {
        for word in words(text).filter(|w| script(w) == Some(of)) {
            for key in word_keys(word, false) {
                if !out.is_empty() {
                    out.push(' ');
                }
                out.push_str(&key);
            }
        }
    }
    out
}

/// The keys a search for `word` looks for: its key, or, when the word is still being typed (`prefix`), the keys a
/// word starting so may have. Empty when the word has no key (digits, or under two letters).
pub fn query_keys(word: &str, prefix: bool) -> Vec<String> {
    if prefix {
        let phones = phones(word);
        let mut keys = Vec::new();
        let full = key(&phones);
        // A nasal typed last may be dropped once the next letter comes (hin… for hindi), or keep its place.
        if let Some(Phone::C(b'n' | b'm')) = phones.last() {
            let cut = key(&phones[..phones.len() - 1]);
            push_key(&mut keys, cut);
        }
        push_key(&mut keys, full);
        keys
    } else {
        word_keys(word, true)
    }
}

/// A word's keys: its key, and when it ends in a nasal the key with or without it. A query takes only the key.
fn word_keys(word: &str, query: bool) -> Vec<String> {
    let mut keys = Vec::new();
    if word.chars().any(char::is_numeric) {
        return keys;
    }
    let phones = phones(word);
    push_key(&mut keys, key(&phones));
    if !query {
        let ends_nasal = word.ends_with(['\u{0901}', '\u{0902}']);
        let n = phones.len();
        let latin_n = n >= 2 && phones[n - 1] == Phone::C(b'n') && matches!(phones[n - 2], Phone::A | Phone::V(_));
        if ends_nasal {
            let mut with_n = phones.clone();
            with_n.push(Phone::C(b'n'));
            push_key(&mut keys, key(&with_n));
        } else if latin_n && !word.chars().any(is_devanagari) {
            push_key(&mut keys, key(&phones[..n - 1]));
        }
    }
    keys
}

fn push_key(keys: &mut Vec<String>, key: String) {
    if key.len() >= MIN_KEY && !keys.contains(&key) {
        keys.push(key);
    }
}

/// The key of a run of phones: nasals before a consonant dropped, `a` left out, a letter twice in a row once.
fn key(phones: &[Phone]) -> String {
    let mut out = String::new();
    // The last phone written, so a repeat right after it is dropped.
    let mut last: Option<Phone> = None;
    for (i, p) in phones.iter().enumerate() {
        let next = phones.get(i + 1);
        match *p {
            Phone::C(b'n') if matches!(next, Some(Phone::C(_))) => {}
            Phone::C(b'm') if matches!(next, Some(Phone::C(b'p' | b'b'))) => {}
            Phone::C(c) | Phone::V(c) => {
                if last != Some(*p) {
                    out.push(char::from(c));
                }
                last = Some(*p);
            }
            Phone::A => last = Some(Phone::A),
        }
    }
    out
}

/// The phones of a word, in Devanagari, Latin, or both.
fn phones(word: &str) -> Vec<Phone> {
    let chars: Vec<char> = word.chars().flat_map(char::to_lowercase).collect();
    let mut out = Vec::with_capacity(chars.len());
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        i += 1;
        if is_devanagari(c) {
            i = devanagari(&chars, i - 1, &mut out);
        } else if let Some(base) = fold_latin(c) {
            for b in base.bytes() {
                latin(b, &chars, &mut i, &mut out);
            }
        }
    }
    out
}

/// Folds a Latin letter to ASCII lowercase (`None` for marks and anything else).
fn fold_latin(c: char) -> Option<&'static str> {
    if c.is_ascii_lowercase() {
        // A one-letter str for each ASCII letter.
        const ASCII: &str = "abcdefghijklmnopqrstuvwxyz";
        let n = usize::from(c as u8 - b'a');
        return ASCII.get(n..=n);
    }
    Some(match c {
        'à' | 'á' | 'â' | 'ã' | 'ä' | 'å' | 'ā' | 'ă' | 'ą' => "a",
        'æ' => "ae",
        'ç' | 'ć' | 'ĉ' | 'ċ' | 'č' => "c",
        'ď' | 'đ' | 'ḍ' | 'ḏ' => "d",
        'è' | 'é' | 'ê' | 'ë' | 'ē' | 'ĕ' | 'ė' | 'ę' | 'ě' => "e",
        'ĝ' | 'ğ' | 'ġ' | 'ģ' => "g",
        'ĥ' | 'ħ' | 'ḥ' => "h",
        'ì' | 'í' | 'î' | 'ï' | 'ĩ' | 'ī' | 'ĭ' | 'į' | 'ı' => "i",
        'ĵ' => "j",
        'ķ' => "k",
        'ĺ' | 'ļ' | 'ľ' | 'ŀ' | 'ł' | 'ḷ' | 'ḹ' | 'ḻ' => "l",
        // IAST anusvara: a nasal that only colours the next sound, as in Devanagari.
        'ṁ' | 'ṃ' => "",
        'ñ' | 'ń' | 'ņ' | 'ň' | 'ṅ' | 'ṇ' => "n",
        'ò' | 'ó' | 'ô' | 'õ' | 'ö' | 'ø' | 'ō' | 'ŏ' | 'ő' => "o",
        'œ' => "oe",
        'ŕ' | 'ŗ' | 'ř' | 'ṛ' | 'ṝ' | 'ṟ' => "r",
        'ś' | 'ŝ' | 'ş' | 'š' | 'ṣ' => "s",
        'ß' => "ss",
        'ţ' | 'ť' | 'ŧ' | 'ṭ' => "t",
        'ù' | 'ú' | 'û' | 'ü' | 'ũ' | 'ū' | 'ŭ' | 'ů' | 'ű' | 'ų' => "u",
        'ŵ' => "w",
        'ý' | 'ÿ' | 'ŷ' | 'ẏ' => "y",
        'ź' | 'ż' | 'ž' => "z",
        _ => return None,
    })
}

fn is_latin_vowel(b: u8) -> bool {
    matches!(b, b'a' | b'e' | b'i' | b'o' | b'u')
}

/// The next ASCII letter of a Latin word, if it is one (accents fold; marks are skipped).
fn peek_latin(chars: &[char], i: usize) -> Option<u8> {
    chars.get(i..)?.iter().filter(|c| !is_mark(**c)).find_map(|c| fold_latin(*c).and_then(|s| s.bytes().next()))
}

/// Skips the `h` of an aspirate (`kh`, `chh`…) after a consonant.
fn skip_h(chars: &[char], i: &mut usize) {
    while chars.get(*i).is_some_and(|c| *c == 'h') {
        *i += 1;
    }
}

/// One Latin letter `b`; `i` points past it, and moves past an `h` it takes.
fn latin(b: u8, chars: &[char], i: &mut usize, out: &mut Vec<Phone>) {
    let next = peek_latin(chars, *i);
    let consonant = |out: &mut Vec<Phone>, c: u8| out.push(Phone::C(c));
    match b {
        b'a' => out.push(Phone::A),
        b'e' | b'i' => out.push(Phone::V(b'i')),
        b'o' | b'u' => out.push(Phone::V(b'u')),
        b'y' if next.is_none_or(|n| !is_latin_vowel(n)) && matches!(out.last(), Some(Phone::C(_))) => {
            out.push(Phone::V(b'i'));
        }
        b'h' => consonant(out, b'h'),
        b'c' => {
            if next == Some(b'h') {
                skip_h(chars, i);
                consonant(out, b'c');
            } else if next == Some(b'c') {
                // The first of a doubled ch (accha).
                consonant(out, b'c');
            } else if matches!(next, Some(b'e' | b'i' | b'y')) {
                consonant(out, b's');
            } else {
                consonant(out, b'k');
            }
        }
        _ => {
            if next == Some(b'h') {
                skip_h(chars, i);
            }
            match b {
                b'v' | b'w' => consonant(out, b'b'),
                b'f' => consonant(out, b'p'),
                b'z' => consonant(out, b'j'),
                b'q' => consonant(out, b'k'),
                b'x' => {
                    consonant(out, b'k');
                    consonant(out, b's');
                }
                b'a'..=b'z' => consonant(out, b),
                _ => {}
            }
        }
    }
}

/// The key letter of a Devanagari consonant (nukta letters included), or `None`.
fn consonant_of(c: char) -> Option<u8> {
    Some(match c {
        'क' | 'ख' | '\u{0958}' | '\u{0959}' => b'k',
        'ग' | 'घ' | '\u{095A}' => b'g',
        'च' | 'छ' => b'c',
        'ज' | 'झ' | '\u{095B}' => b'j',
        'ट' | 'ठ' | 'त' | 'थ' => b't',
        'ड' | 'ढ' | 'द' | 'ध' | '\u{095C}' | '\u{095D}' => b'd',
        'ङ' | 'ञ' | 'ण' | 'न' | 'ऩ' => b'n',
        'प' | 'फ' | '\u{095E}' => b'p',
        'ब' | 'भ' | 'व' => b'b',
        'म' => b'm',
        'य' | '\u{095F}' => b'y',
        'र' | 'ऱ' => b'r',
        'ल' | 'ळ' | 'ऴ' => b'l',
        'श' | 'ष' | 'स' => b's',
        'ह' => b'h',
        _ => return None,
    })
}

/// The vowel of a Devanagari vowel letter or sign: `a`, `i`, `u`, or `r` for ऋ (`ri`).
fn vowel_of(c: char) -> Option<u8> {
    Some(match c {
        'अ' | 'आ' | 'ा' => b'a',
        'इ' | 'ई' | 'ए' | 'ऐ' | 'ऍ' | 'ऎ' | 'ि' | 'ी' | 'े' | 'ै' | 'ॅ' | 'ॆ' => b'i',
        'उ' | 'ऊ' | 'ओ' | 'औ' | 'ऑ' | 'ऒ' | 'ु' | 'ू' | 'ो' | 'ौ' | 'ॉ' | 'ॊ' => b'u',
        'ऋ' | 'ॠ' | 'ृ' | 'ॄ' => b'r',
        'ऌ' | 'ॡ' | 'ॢ' | 'ॣ' => b'l',
        _ => return None,
    })
}

fn push_vowel(v: u8, out: &mut Vec<Phone>) {
    match v {
        b'a' => out.push(Phone::A),
        b'r' | b'l' => {
            out.push(Phone::C(v));
            out.push(Phone::V(b'i'));
        }
        _ => out.push(Phone::V(v)),
    }
}

/// The Devanagari character at `i`, with the signs after it; returns the index past them.
fn devanagari(chars: &[char], mut i: usize, out: &mut Vec<Phone>) -> usize {
    let c = chars[i];
    i += 1;
    if let Some(mut k) = consonant_of(c) {
        // ज्ञ is said gy.
        if c == 'ज' && chars.get(i) == Some(&'्') && chars.get(i + 1) == Some(&'ञ') {
            out.push(Phone::C(b'g'));
            i += 2;
            k = b'y';
        }
        out.push(Phone::C(k));
        // Its vowel: a sign, none after a virama, or the inherent a.
        while chars.get(i).is_some_and(|c| matches!(c, '\u{093C}' | '\u{200C}' | '\u{200D}')) {
            i += 1;
        }
        match chars.get(i) {
            Some('्') => i += 1,
            Some(&s) if vowel_of(s).is_some() && !is_independent(s) => {
                push_vowel(vowel_of(s).unwrap_or(b'a'), out);
                i += 1;
            }
            _ => out.push(Phone::A),
        }
    } else if let Some(v) = vowel_of(c) {
        push_vowel(v, out);
    } else if c == 'ॐ' {
        out.push(Phone::V(b'u'));
        out.push(Phone::C(b'm'));
    } else if let Some(d) = c.to_digit(10) {
        // Devanagari digits: words with digits have no key.
        let _ = d;
    }
    // Anusvara, chandrabindu, visarga, nukta, avagraha and the rest: no sound of their own here.
    i
}

fn is_independent(c: char) -> bool {
    ('\u{0904}'..='\u{0914}').contains(&c) || matches!(c, '\u{0960}' | '\u{0961}')
}

/// The most bytes of terms the server keeps for one record: words past it aren't searched on the server. Postgres
/// refuses a `tsvector` over 1 MB, and a record that big would otherwise fail every commit.
pub const MAX_SERVER_TERMS: usize = 256 * 1024;

/// The terms the server's search index holds for a record's searchable texts, separated by spaces (design §14.2 B6).
/// Plain ASCII words every backend's full-text index splits the same way (Postgres `simple`, MySQL InnoDB FULLTEXT,
/// SQLite FTS5), at least three characters long (MySQL's shortest) and never one of MySQL's default stopwords (no
/// stopword starts with `wr`, `kd` or `kl`): each word as written, `wr` and its folded form (lowercase, Latin
/// diacritics folded, any other letter as `u` and its code point in hex), and its key, `kd` or `kl` and the key by
/// the word's script. At most [`MAX_SERVER_TERMS`] bytes: the words of a longer text after that aren't kept.
pub fn server_terms<'a>(texts: impl IntoIterator<Item = &'a str>) -> String {
    let mut out = String::new();
    let mut push = |term: &str| {
        if out.len() + term.len() + 1 > MAX_SERVER_TERMS {
            return false;
        }
        if !out.is_empty() {
            out.push(' ');
        }
        out.push_str(term);
        true
    };
    for text in texts {
        for word in words(text) {
            let written = written_term(word);
            if written.len() > 2 && !push(&written) {
                return out;
            }
            let tag = match script(word) {
                Some(Script::Devanagari) => "kd",
                Some(Script::Latin) => "kl",
                None => continue,
            };
            for k in word_keys(word, false) {
                if !push(&format!("{tag}{k}")) {
                    return out;
                }
            }
        }
    }
    out
}

/// How well a record's `terms` ([`server_terms`]) match `query` ([`server_query`]), from the record alone (no
/// statistics of other records, which may be other tenants'): for each word, its occurrences (a key counts half),
/// saturating and weighed by the record's length as BM25 does, without the inverse document frequency. Higher is
/// better; 0 when nothing matches.
pub fn server_score(terms: &str, query: &[ServerTerm]) -> f64 {
    const K1: f64 = 1.2;
    const B: f64 = 0.75;
    /// A typical record's terms, standing in for the average length BM25 would take from every record.
    const TYPICAL: f64 = 50.0;
    let tokens: Vec<&str> = terms.split(' ').filter(|t| !t.is_empty()).collect();
    let norm = 1.0 - B + B * tokens.len() as f64 / TYPICAL;
    let mut score = 0.0;
    for word in query {
        let mut f = 0.0;
        for token in &tokens {
            let hit = |alt: &String| if word.prefix { token.starts_with(alt.as_str()) } else { *token == alt.as_str() };
            if word.any.first().is_some_and(hit) {
                f += 1.0;
            } else if word.any.iter().skip(1).any(hit) {
                f += 0.5;
            }
        }
        score += f * (K1 + 1.0) / (f + K1 * norm);
    }
    score
}

/// One word of a server search: a record matches it when its terms hold any of `any`, each as a prefix when
/// `prefix` (the word is still being typed).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ServerTerm {
    /// The terms that match the word: as written, and by key ([`server_terms`]).
    pub any: Vec<String>,
    /// Whether each term is a prefix.
    pub prefix: bool,
}

/// What a server search for `text` looks for, one [`ServerTerm`] per word, every one of which must match: the word
/// as written, or by its key, a word typed in Latin letters among the keys of Devanagari words and one typed in
/// Devanagari among the keys of both. The last word is a prefix unless the text ends after it. Empty when there is
/// no word.
pub fn server_query(text: &str) -> Vec<ServerTerm> {
    let all: Vec<&str> = words(text).collect();
    let typing = text.chars().next_back().is_some_and(in_word);
    let last = all.len().saturating_sub(1);
    all.iter()
        .enumerate()
        .map(|(n, word)| {
            let prefix = typing && n == last;
            let mut any = vec![written_term(word)];
            let tags: &[&str] = match script(word) {
                Some(Script::Devanagari) => &["kd", "kl"],
                Some(Script::Latin) => &["kd"],
                None => &[],
            };
            for key in query_keys(word, prefix) {
                any.extend(tags.iter().map(|t| format!("{t}{key}")));
            }
            ServerTerm { any, prefix }
        })
        .collect()
}

/// A word as written, as a server term: `wr`, then each character folded (ASCII letters and digits as they are,
/// Latin letters without their accents, any other letter or digit as `u` and its code point in hex; marks inside a
/// word with them, zero-width joiners left out). A prefix of a word gives a prefix of its term.
fn written_term(word: &str) -> String {
    let mut out = String::from("wr");
    for c in word.chars().flat_map(char::to_lowercase) {
        if c.is_ascii_alphanumeric() {
            out.push(c);
        } else if let Some(f) = fold_latin(c).filter(|f| !f.is_empty()) {
            out.push_str(f);
        } else if matches!(c, 'ṁ' | 'ṃ') {
            out.push('m');
        } else if matches!(c, '\u{0300}'..='\u{036F}' | '\u{200C}' | '\u{200D}') {
            // Latin combining accents fold away, as precomposed ones do.
        } else {
            use std::fmt::Write as _;
            let _ = write!(out, "u{:04x}", u32::from(c));
        }
    }
    out
}

/// What the server's index of collection `c` is built from, as an id: its id, the fields it indexes
/// ([`Collection::server_fts`]) and the rules of [`server_terms`]. `None` when the server indexes nothing of it. A
/// server builds the index again when the id changes.
pub fn server_spec(c: &crate::Collection) -> Option<[u8; 16]> {
    use sha2::{Digest, Sha256};
    let fields = c.server_fts();
    if fields.is_empty() {
        return None;
    }
    let mut h = Sha256::new();
    h.update(b"teisync search v1");
    h.update(c.id.0.to_be_bytes());
    for f in fields {
        h.update(f.tag.0.to_be_bytes());
    }
    h.update(KEYS_VERSION.to_be_bytes());
    h.update(SERVER_FORMAT.to_be_bytes());
    let mut id = [0; 16];
    id.copy_from_slice(&h.finalize()[..16]);
    Some(id)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn k(word: &str) -> Vec<String> {
        word_keys(word, false)
    }

    #[test]
    fn nepali_and_hindi_words_meet_their_romanised_forms() {
        for (deva, latin, key) in [
            ("काठमाडौं", "kathmandu", "ktmdu"),
            ("नमस्ते", "namaste", "nmsti"),
            ("हिन्दी", "hindi", "hidi"),
            ("नेपाल", "nepal", "nipl"),
            ("नेपाली", "nepali", "nipli"),
            ("पोखरा", "pokhara", "pukr"),
            ("धन्यवाद", "dhanyabad", "dybd"),
            ("धन्यवाद", "dhanyavaad", "dybd"),
            ("भारत", "bharat", "brt"),
            ("कृष्ण", "krishna", "krisn"),
            ("ज्ञान", "gyan", "gyn"),
            ("प्यार", "pyaar", "pyr"),
            ("भाई", "bhai", "bi"),
            ("स्वागत", "swagat", "sbgt"),
            ("सम्झना", "samjhana", "smjn"),
            ("दिल्ली", "dilli", "dili"),
            ("दिल्ली", "delhi", "dili"),
            ("लड़का", "ladka", "ldk"),
            ("\u{0932}\u{095C}\u{0915}\u{093E}", "ladka", "ldk"),
            ("ज़िन्दगी", "zindagi", "jidgi"),
            ("फ़िल्म", "film", "pilm"),
            ("शान्ति", "shanti", "sti"),
            ("विकास", "vikas", "biks"),
            ("विकास", "bikas", "biks"),
            ("गंगा", "ganga", "gg"),
            ("संसार", "sansar", "ssr"),
            ("हाम्रो", "hamro", "hmru"),
            ("हरु", "haru", "hru"),
            ("चिया", "chiya", "ciy"),
            ("मन्दिर", "mandir", "mdir"),
            ("रामायण", "ramayana", "rmyn"),
            ("खाना", "khana", "kn"),
            ("पानी", "pani", "pni"),
        ] {
            assert_eq!(k(deva).first().map(String::as_str), Some(key), "{deva}");
            assert_eq!(k(latin).first().map(String::as_str), Some(key), "{latin}");
        }
        // A letter written twice counts once, and a key of one letter isn't used.
        assert_eq!(k("accha"), k("अच्छा"));
        assert_eq!(k("acha"), Vec::<String>::new());
        // IAST and capitals fold to the same keys.
        assert_eq!(k("Kāṭhmāḍauṃ")[0], "ktmdu");
        assert_eq!(k("NAMASTE")[0], "nmsti");
    }

    #[test]
    fn a_final_nasal_is_keyed_both_ways() {
        assert_eq!(k("हैं"), ["hi", "hin"]);
        assert_eq!(k("hain"), ["hin", "hi"]);
        assert_eq!(word_keys("hain", true), ["hin"]);
        assert_eq!(word_keys("हैं", true), ["hi"]);
        assert_eq!(k("पान"), ["pn"]);
        assert!(k("pan").contains(&"pn".to_owned()));
        assert_eq!(k("काठमाडौं"), ["ktmdu", "ktmdun"]);
    }

    #[test]
    fn prefixes_typed_so_far() {
        assert_eq!(query_keys("kath", true), ["kt"]);
        assert_eq!(query_keys("hin", true), ["hi", "hin"]);
        assert_eq!(query_keys("काठ", true), ["kt"]);
        assert_eq!(query_keys("sam", true), ["sm"]);
        assert!(query_keys("k", true).is_empty(), "one letter is too little");
    }

    #[test]
    fn any_devanagari_or_latin_sequence_keys_without_failing() {
        let mut chars: Vec<char> = ('\u{0900}'..='\u{097F}').collect();
        chars.extend(['a', 'h', 'n', 'c', 'y', 'ṃ', '\u{0301}', '\u{200D}', 'x']);
        for a in &chars {
            for b in &chars {
                let w: String = [*a, *b, *a].iter().collect();
                for key in word_keys(&w, false).into_iter().chain(query_keys(&w, true)) {
                    assert!(key.len() >= MIN_KEY && key.bytes().all(|b| b.is_ascii_lowercase()), "{w:?}: {key}");
                }
            }
        }
    }

    #[test]
    fn server_terms_are_ascii_words_both_scripts_meet_in() {
        assert_eq!(server_terms(["Trip to Kathmandu!"]), "wrtrip kltrip wrto kltu wrkathmandu klktmdu");
        assert_eq!(
            server_terms(["नमस्ते"]),
            "wru0928u092eu0938u094du0924u0947 kdnmsti",
            "Devanagari as code points, then its key"
        );
        assert_eq!(server_terms(["Café a 2080"]), "wrcafe klkpi wra wr2080", "no key for one letter or digits");
        assert_eq!(server_terms(["w"]), "wrw", "never MySQL's stopword www");
        let long = "word ".repeat(100_000);
        let capped = server_terms([long.as_str()]);
        assert!(capped.len() <= MAX_SERVER_TERMS && capped.len() > MAX_SERVER_TERMS - 16, "{}", capped.len());
        let all = server_terms(["काठमाडौं हिन्दी zindagi Kāṭhmāḍauṃ"]);
        assert!(all.split(' ').all(|t| t.len() >= 3 && t.bytes().all(|b| b.is_ascii_alphanumeric())), "{all}");

        // A Latin word looks among the keys of Devanagari words; a Devanagari word among both.
        let q = server_query("kathmandu हिन्दी");
        assert_eq!(q[0], ServerTerm { any: vec!["wrkathmandu".into(), "kdktmdu".into()], prefix: false });
        assert_eq!(q[1].any[1..], ["kdhidi".to_owned(), "klhidi".to_owned()]);
        assert!(q[1].prefix && q[1].any[0].starts_with("wru0939"));

        // Scores come from the record alone: more of a word ranks higher, a key counts less, a longer record less.
        let kathmandu = server_query("kathmandu ");
        let score = |terms: &str| server_score(terms, &kathmandu);
        assert!(score("wrkathmandu wrkathmandu") > score("wrkathmandu"));
        assert!(score("wrkathmandu") > score("kdktmdu"));
        assert!(score("wrkathmandu") > score(&format!("wrkathmandu {}", "wrother ".repeat(200))));
        assert!(score("kdktmdu") > 0.0 && score("wrother") == 0.0);
        assert!(server_score("wrkathmandu", &server_query("kath")) > 0.0, "a prefix");
        assert!(server_query("kath ").iter().all(|t| !t.prefix));
        assert_eq!(server_query(" - "), Vec::<ServerTerm>::new());
        // A prefix of a word gives a prefix of its term, in either script.
        assert!(written_term("काठमाडौं").starts_with(&written_term("काठ")));
    }

    #[test]
    fn the_server_spec_follows_what_it_indexes() {
        let s = |fields: &str, fts: &str| {
            crate::Schema::from_toml(&format!("version = 1\n[collections.n]\nid = 1\nfields = {{ {fields} }}\n{fts}"))
                .unwrap()
        };
        let plain = "a = { tag = 1, type = \"text\" }, b = { tag = 2, type = \"text\" }";
        let one = server_spec(&s(plain, "fts = [\"a\"]").collections["n"]).unwrap();
        assert_eq!(server_spec(&s(plain, "fts = [\"a\"]").collections["n"]), Some(one));
        assert_ne!(server_spec(&s(plain, "fts = [\"a\", \"b\"]").collections["n"]), Some(one));
        assert_eq!(server_spec(&s(plain, "").collections["n"]), None);
        // Never what the server can't read or others may not see.
        let hidden = "a = { tag = 1, type = \"text\", class = \"c3\" }, b = { tag = 2, type = \"text\", local = true }, \
                      c = { tag = 3, type = \"text\", visibility = \"roles:[1]\" }";
        let c = s(hidden, "fts = [\"a\", \"b\", \"c\"]");
        assert_eq!(c.collections["n"].server_fts().len(), 0);
        assert_eq!(server_spec(&c.collections["n"]), None);
        let private = s(plain, "fts = [\"a\"]\nprivacy = \"private\"");
        assert_eq!(server_spec(&private.collections["n"]), None);
    }

    #[test]
    fn words_split_on_punctuation_and_keep_their_marks() {
        let w: Vec<&str> = words("नमस्ते, संसार! kathmandu's café 2080 ").collect();
        assert_eq!(w, ["नमस्ते", "संसार", "kathmandu", "s", "café", "2080"]);
        assert_eq!(index_keys(Script::Devanagari, ["नमस्ते संसार kathmandu", "2080 a"]), "nmsti ssr");
        assert_eq!(index_keys(Script::Latin, ["नमस्ते kathmandu", "2080 a"]), "ktmdu");
        assert_eq!(script("२०८०"), Some(Script::Devanagari));
        assert_eq!((script("Café"), script("2080"), script("தமிழ்")), (Some(Script::Latin), None, None));
        assert!(k("२०८०").is_empty() && k("covid19").is_empty(), "words with digits have no key");
    }
}
