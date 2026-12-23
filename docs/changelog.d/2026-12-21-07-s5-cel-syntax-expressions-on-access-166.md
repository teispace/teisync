change: §5: CEL-syntax expressions on access tables (`create_if`, `update_if`, `delete_if`; groups' `create_if`, `update_if`) over one op (`op`, `role`, `record`, `new`, `changed`), compiled to a versioned bytecode (v1) with one bounded interpreter for the server and devices; no new dependency
why: Rules a role list can't say, the same on both sides (#166, part 2)
