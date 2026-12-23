change: §14.2 B6: push targets: a device registers where notifications reach it (`/v1/push/targets/{id}`: APNs, APNs sandbox, FCM or Web Push; app or Live Activity), at most 8 per device, removed with the device or the account; tokens are never logged or returned
why: The notify worker needs addresses for each recipient device (#180, part 1)
