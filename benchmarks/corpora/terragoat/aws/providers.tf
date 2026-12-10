
provider "aws" {
  profile = var.profile
  region  = var.region
}

provider "aws" {
  alias      = "plain_text_access_keys_provider"
  region     = "us-west-1"
  access_key = var.aws_access_key_placeholder
  secret_key = var.aws_secret_key_placeholder
}

terraform {
  backend "s3" {
    encrypt = true
  }
}
