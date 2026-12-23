change: §14.2 B6: scheduled notifications in the SDK: `Client::schedule_notify` (a `Notice` whose payload is sealed with `seal_for_space` in a private space and sent as given elsewhere; refused for a space the device doesn't know yet), `extend_scheduled`, `cancel_scheduled` and `scheduled`; C ABI 260 to 263, Swift and Kotlin wrappers
why: Apps arm dead-man alerts from the device (#181, part 2)
