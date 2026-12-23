change: §7.7, §10: the formats and key backends of server-side field encryption: `teisync_crypto::field`, the `FieldCipher` trait and its local backend `KeyDir` (`server/fieldkeys`); the server doesn't use them yet
why: Keys whose destruction reaches database backups too (#171, part 2)
