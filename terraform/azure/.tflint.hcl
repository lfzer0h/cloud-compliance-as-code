config {
  call_module_type = "local"
}

# Root provider and version constraints are centralized in provider.tf at each cloud root
rule "terraform_required_version" {
  enabled = false
}

rule "terraform_required_providers" {
  enabled = false
}
