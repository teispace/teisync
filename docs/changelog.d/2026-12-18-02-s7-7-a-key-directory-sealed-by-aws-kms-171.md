change: §7.7: a key directory sealed by AWS KMS (`Sealer`, `AwsKms`, `[field_keys] store = "aws_kms"`), signed with the SigV4 signer already in the tree
why: Operators on AWS keep the master key in KMS (#171, part 6)
