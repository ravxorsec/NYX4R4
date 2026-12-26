terraform {
  required_version = ">= 1.4.0"
}

variable "profile" {
  type    = string
  default = "minimal"
  validation {
    condition     = contains(["minimal", "standard", "performance"], var.profile)
    error_message = "Select a supported installer profile."
  }
}

resource "terraform_data" "local_node" {
  input = var.profile

  provisioner "local-exec" {
    working_dir = "${path.module}/../.."
    environment = { PROFILE = var.profile }
    command     = "test ! -e /var/lib/nyx4r4/nyx4r4.db && bash install.sh --deployment in-house --loopback --no-ai --quiet --profile \"$PROFILE\" </dev/null >/dev/null"
    quiet       = true
  }
}
