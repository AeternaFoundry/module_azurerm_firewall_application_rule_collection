variable "firewall_application_rule_collections" {
  description = <<EOT
Map of firewall_application_rule_collections, attributes below
Required:
    - action
    - azure_firewall_name
    - name
    - priority
    - resource_group_name
    - rule (block):
        - description (optional)
        - fqdn_tags (optional)
        - name (required)
        - protocol (optional, block):
            - port (required)
            - type (required)
        - source_addresses (optional)
        - source_ip_groups (optional)
        - target_fqdns (optional)
Optional:
    - timeouts (block):
        - create (optional)
        - delete (optional)
        - read (optional)
        - update (optional)
EOT

  type = map(object({
    action              = string
    azure_firewall_name = string
    name                = string
    priority            = number
    resource_group_name = string
    rule = list(object({
      description = optional(string)
      fqdn_tags   = optional(list(string))
      name        = string
      protocol = optional(list(object({
        port = number
        type = string
      })))
      source_addresses = optional(list(string))
      source_ip_groups = optional(list(string))
      target_fqdns     = optional(list(string))
    }))
    timeouts = optional(object({
      create = optional(string)
      delete = optional(string)
      read   = optional(string)
      update = optional(string)
    }))
  }))
  validation {
    condition = alltrue([
      for k, v in var.firewall_application_rule_collections : (
        length(v.rule) >= 1
      )
    ])
    error_message = "Each rule list must contain at least 1 items"
  }
  validation {
    condition = alltrue([
      for k, v in var.firewall_application_rule_collections : (
        can(regex("^[0-9a-zA-Z]([0-9a-zA-Z._-]{0,}[0-9a-zA-Z_])?$", v.name))
      )
    ])
    error_message = "must begin with a letter or number, end with a letter, number or underscore, and may contain only letters, numbers, underscores, periods, or hyphens"
  }
  validation {
    condition = alltrue([
      for k, v in var.firewall_application_rule_collections : (
        can(regex("^[0-9a-zA-Z]([0-9a-zA-Z._-]{0,}[0-9a-zA-Z_])?$", v.azure_firewall_name))
      )
    ])
    error_message = "must begin with a letter or number, end with a letter, number or underscore, and may contain only letters, numbers, underscores, periods, or hyphens"
  }
  validation {
    condition = alltrue([
      for k, v in var.firewall_application_rule_collections : (
        length(v.resource_group_name) <= 90
      )
    ])
    error_message = "[from resourcegroups.ValidateName: invalid when len(value) > 90]"
  }
  validation {
    condition = alltrue([
      for k, v in var.firewall_application_rule_collections : (
        !endswith(v.resource_group_name, ".")
      )
    ])
    error_message = "[from resourcegroups.ValidateName: must not end with \".\"]"
  }
  validation {
    condition = alltrue([
      for k, v in var.firewall_application_rule_collections : (
        length(v.resource_group_name) != 0
      )
    ])
    error_message = "[from resourcegroups.ValidateName: invalid when len(value) == 0]"
  }
  validation {
    condition = alltrue([
      for k, v in var.firewall_application_rule_collections : (
        can(regex("^[-\\w._()]+$", v.resource_group_name))
      )
    ])
    error_message = "[from resourcegroups.ValidateName: must match ^[-\\w._()]+$]"
  }
  validation {
    condition = alltrue([
      for k, v in var.firewall_application_rule_collections : (
        v.priority >= 100 && v.priority <= 65000
      )
    ])
    error_message = "must be between 100 and 65000"
  }
  validation {
    condition = alltrue([
      for k, v in var.firewall_application_rule_collections : (
        contains(["Allow", "Deny"], v.action)
      )
    ])
    error_message = "must be one of: \"Allow\", \"Deny\""
  }
  validation {
    condition = alltrue([
      for k, v in var.firewall_application_rule_collections : (
        alltrue([for item in v.rule : (item.protocol == null || alltrue([for item in item.protocol : (contains(["Http", "Https", "Mssql"], item.type))]))])
      )
    ])
    error_message = "must be one of: \"Http\", \"Https\", \"Mssql\""
  }
  validation {
    condition = alltrue([
      for k, v in var.firewall_application_rule_collections : (
        alltrue([for item in v.rule : (item.protocol == null || alltrue([for item in item.protocol : (item.port >= 1 && item.port <= 65535)]))])
      )
    ])
    error_message = "must be a valid port number (1-65535)"
  }
  # Note: 1 additional provider-side validator is enforced at apply time but not mirrored as validation{} blocks here (bespoke or non-mechanically-translatable).
}

