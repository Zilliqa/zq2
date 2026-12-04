################################################################################
# ZQ2 GCP Terraform apps resources
################################################################################

locals {
  ## The apps load balancer stays until cloudflare_origin.remove_load_balancer is set.
  apps_load_balancer = !var.apps.cloudflare_origin.remove_load_balancer
  ## stats_only_load_balancer keeps it for stats alone: Otterscan and the classic certificate leave it.
  stats_only_load_balancer = local.apps_load_balancer && var.apps.stats_only_load_balancer
  otterscan_load_balancer  = local.apps_load_balancer && !var.apps.stats_only_load_balancer
  stats_host               = "stats.${var.subdomain}"
}

resource "google_compute_firewall" "allow_apps_cloudflare" {
  count = var.apps.cloudflare_origin.enabled ? 1 : 0

  name    = "${var.chain_name}-apps-allow-cloudflare-https"
  network = local.network_name

  direction     = "INGRESS"
  source_ranges = var.apps.cloudflare_origin.ipv4_ranges

  target_tags = [format("%s-%s", var.chain_name, "apps")]

  allow {
    protocol = "tcp"
    ports    = ["443"]
  }
}

resource "google_compute_firewall" "allow_apps_external_http" {
  count = local.apps_load_balancer ? 1 : 0

  name    = "${var.chain_name}-apps-allow-external-http"
  network = local.network_name

  direction     = "INGRESS"
  source_ranges = local.google_load_balancer_ip_ranges

  target_tags = [format("%s-%s", var.chain_name, "apps")]

  allow {
    protocol = "tcp"
    ports    = local.stats_only_load_balancer ? ["3000"] : ["80", "8080", "3000"]
  }
}

module "apps" {
  source = "./modules/node"

  config     = var.apps
  chain_name = var.chain_name

  role         = "apps"
  labels       = local.labels
  network_tags = []

  metadata = {
    subdomain = base64encode(var.subdomain)
  }

  service_account_iam = local.default_service_account_iam
}

resource "google_compute_instance_group" "apps" {
  for_each = local.apps_load_balancer ? toset(module.apps.zones) : toset([])

  name      = "${var.chain_name}-apps-${each.key}"
  zone      = each.key
  instances = [for instance in module.apps.instances : instance.self_link if instance.zone == each.key]

  dynamic "named_port" {
    for_each = local.otterscan_load_balancer ? [1] : []
    content {
      name = "otterscan"
      port = "80"
    }
  }

  dynamic "named_port" {
    for_each = var.apps.enable_faucet ? [1] : []
    content {
      name = "spout"
      port = "8080"
    }
  }

  named_port {
    name = "stats"
    port = "3000"
  }
}

resource "google_compute_health_check" "otterscan" {
  count = local.otterscan_load_balancer ? 1 : 0

  name = "${var.chain_name}-otterscan"

  http_health_check {
    port_name          = "otterscan"
    port_specification = "USE_NAMED_PORT"
    request_path       = "/"
  }
}

resource "google_compute_health_check" "spout" {
  count = var.apps.enable_faucet && local.apps_load_balancer ? 1 : 0
  name  = "${var.chain_name}-spout"

  http_health_check {
    port_name          = "spout"
    port_specification = "USE_NAMED_PORT"
    request_path       = "/"
  }
}

resource "google_compute_health_check" "stats" {
  count = local.apps_load_balancer ? 1 : 0

  name = "${var.chain_name}-stats"

  http_health_check {
    port_name          = "stats"
    port_specification = "USE_NAMED_PORT"
    request_path       = "/"
  }
}

resource "google_compute_backend_service" "otterscan" {
  count = local.otterscan_load_balancer ? 1 : 0

  name                  = "${var.chain_name}-apps-otterscan"
  health_checks         = [google_compute_health_check.otterscan[0].id]
  port_name             = "otterscan"
  load_balancing_scheme = "EXTERNAL_MANAGED"
  enable_cdn            = false
  session_affinity      = "CLIENT_IP"

  dynamic "backend" {
    for_each = var.apps.detach_load_balancer ? {} : google_compute_instance_group.apps
    content {
      group           = backend.value.self_link
      balancing_mode  = "UTILIZATION"
      capacity_scaler = 1.0
    }
  }
}

resource "google_compute_backend_service" "spout" {
  count                 = var.apps.enable_faucet && local.apps_load_balancer ? 1 : 0
  name                  = "${var.chain_name}-apps-spout"
  health_checks         = [google_compute_health_check.spout[0].id]
  port_name             = "spout"
  load_balancing_scheme = "EXTERNAL_MANAGED"
  enable_cdn            = false
  session_affinity      = "CLIENT_IP"

  dynamic "backend" {
    for_each = var.apps.detach_load_balancer ? {} : google_compute_instance_group.apps
    content {
      group           = backend.value.self_link
      balancing_mode  = "UTILIZATION"
      capacity_scaler = 1.0
    }
  }

  ## Attach Cloud Armor policy to the backend service.
  ## See the note on google_compute_backend_service.api for why we use splat.
  security_policy = one(module.spout_security_policies[*].policy.self_link)
}

resource "google_compute_backend_service" "stats" {
  count = local.apps_load_balancer ? 1 : 0

  name                  = "${var.chain_name}-apps-stats"
  health_checks         = [google_compute_health_check.stats[0].id]
  port_name             = "stats"
  load_balancing_scheme = "EXTERNAL_MANAGED"
  enable_cdn            = false
  session_affinity      = "CLIENT_IP"
  ## The load balancer closes a websocket when the backend timeout runs out (30 s by default), and stats
  ## agents and dashboard viewers hold one open for as long as they run.
  timeout_sec = 86400

  dynamic "backend" {
    for_each = var.apps.detach_load_balancer ? {} : google_compute_instance_group.apps
    content {
      group           = backend.value.self_link
      balancing_mode  = "UTILIZATION"
      capacity_scaler = 1.0
    }
  }
}

resource "google_compute_url_map" "apps_http_redirect" {
  count = local.apps_load_balancer ? 1 : 0

  name = "${var.chain_name}-apps-http-redirect"

  default_url_redirect {
    https_redirect         = true
    redirect_response_code = "MOVED_PERMANENTLY_DEFAULT"
    strip_query            = false
  }
}

resource "google_compute_url_map" "apps" {
  count = local.apps_load_balancer ? 1 : 0

  name = "${var.chain_name}-apps"

  ## Reject requests whose Host header does not match any host_rule.
  default_url_redirect {
    https_redirect         = true
    redirect_response_code = "FOUND"
    strip_query            = true
    host_redirect          = "www.zilliqa.com"
    path_redirect          = "/"
  }

  dynamic "host_rule" {
    for_each = local.otterscan_load_balancer ? [1] : []
    content {
      hosts        = concat(["otterscan.${var.subdomain}"], var.apps.alternative_ssl_domains.otterscan)
      path_matcher = "otterscan"
    }
  }

  dynamic "host_rule" {
    for_each = var.apps.enable_faucet ? [1] : []
    content {
      hosts        = concat(["faucet.${var.subdomain}"], var.apps.alternative_ssl_domains.faucet)
      path_matcher = "faucet"
    }
  }

  host_rule {
    hosts        = concat([local.stats_host], var.apps.alternative_ssl_domains.stats)
    path_matcher = "stats"
  }

  dynamic "path_matcher" {
    for_each = local.otterscan_load_balancer ? [1] : []
    content {
      name            = "otterscan"
      default_service = google_compute_backend_service.otterscan[0].id
    }
  }

  dynamic "path_matcher" {
    for_each = var.apps.enable_faucet ? [1] : []
    content {
      name            = "faucet"
      default_service = google_compute_backend_service.spout[0].id
    }
  }

  path_matcher {
    name            = "stats"
    default_service = google_compute_backend_service.stats[0].id
  }
}

resource "google_compute_managed_ssl_certificate" "apps" {
  count = local.otterscan_load_balancer ? 1 : 0

  name = "${var.chain_name}-apps"

  managed {
    domains = concat(
      ["otterscan.${var.subdomain}"],
      var.apps.enable_faucet ? ["faucet.${var.subdomain}"] : [],
      ["stats.${var.subdomain}"],
      var.apps.alternative_ssl_domains.otterscan,
      var.apps.enable_faucet ? var.apps.alternative_ssl_domains.faucet : [],
      var.apps.alternative_ssl_domains.stats
    )
  }
}

## A classic managed certificate is only issued once DNS points at the load balancer; this one is authorized
## through a CNAME (stats_dns_authorization output), so it is active before the stats record moves.
resource "google_certificate_manager_dns_authorization" "stats" {
  count = local.stats_only_load_balancer ? 1 : 0

  name   = "${var.chain_name}-stats"
  domain = local.stats_host
}

resource "google_certificate_manager_certificate" "stats" {
  count = local.stats_only_load_balancer ? 1 : 0

  name = "${var.chain_name}-stats"

  managed {
    domains            = [local.stats_host]
    dns_authorizations = [google_certificate_manager_dns_authorization.stats[0].id]
  }
}

resource "google_certificate_manager_certificate_map" "stats" {
  count = local.stats_only_load_balancer ? 1 : 0

  name = "${var.chain_name}-stats"
}

resource "google_certificate_manager_certificate_map_entry" "stats" {
  count = local.stats_only_load_balancer ? 1 : 0

  name         = "${var.chain_name}-stats"
  map          = google_certificate_manager_certificate_map.stats[0].name
  hostname     = local.stats_host
  certificates = [google_certificate_manager_certificate.stats[0].id]
}

resource "google_compute_target_http_proxy" "apps" {
  count = local.apps_load_balancer ? 1 : 0

  name    = "${var.chain_name}-apps-target-proxy"
  url_map = google_compute_url_map.apps[0].id
}

resource "google_compute_target_https_proxy" "apps" {
  count = local.apps_load_balancer ? 1 : 0

  name             = "${var.chain_name}-apps-target-proxy"
  url_map          = google_compute_url_map.apps[0].id
  ssl_certificates = local.stats_only_load_balancer ? null : [google_compute_managed_ssl_certificate.apps[0].id]
  certificate_map  = local.stats_only_load_balancer ? "//certificatemanager.googleapis.com/${google_certificate_manager_certificate_map.stats[0].id}" : null
  ssl_policy       = google_compute_ssl_policy.custom.id
}

data "google_compute_global_address" "otterscan" {
  count = local.otterscan_load_balancer ? 1 : 0

  name = "otterscan-${replace(var.subdomain, ".", "-")}"
}

data "google_compute_global_address" "faucet" {
  count = var.apps.enable_faucet && local.apps_load_balancer ? 1 : 0
  name  = "faucet-${replace(var.subdomain, ".", "-")}"
}

data "google_compute_global_address" "stats" {
  count = local.apps_load_balancer ? 1 : 0

  name = "stats-${replace(var.subdomain, ".", "-")}"
}

resource "google_compute_global_forwarding_rule" "otterscan_http" {
  count = local.otterscan_load_balancer ? 1 : 0

  name                  = "${var.chain_name}-otterscan-forwarding-rule-http"
  ip_protocol           = "TCP"
  load_balancing_scheme = "EXTERNAL_MANAGED"
  port_range            = "80"
  target                = google_compute_target_http_proxy.apps[0].id
  ip_address            = data.google_compute_global_address.otterscan[0].address
}

resource "google_compute_global_forwarding_rule" "otterscan_https" {
  count = local.otterscan_load_balancer ? 1 : 0

  name                  = "${var.chain_name}-otterscan-forwarding-rule-https"
  ip_protocol           = "TCP"
  load_balancing_scheme = "EXTERNAL_MANAGED"
  port_range            = "443"
  target                = google_compute_target_https_proxy.apps[0].id
  ip_address            = data.google_compute_global_address.otterscan[0].address
}

resource "google_compute_global_forwarding_rule" "faucet_http" {
  count                 = var.apps.enable_faucet && local.apps_load_balancer ? 1 : 0
  name                  = "${var.chain_name}-faucet-forwarding-rule-http"
  ip_protocol           = "TCP"
  load_balancing_scheme = "EXTERNAL_MANAGED"
  port_range            = "80"
  target                = google_compute_target_http_proxy.apps[0].id
  ip_address            = data.google_compute_global_address.faucet[0].address
}

resource "google_compute_global_forwarding_rule" "faucet_https" {
  count                 = var.apps.enable_faucet && local.apps_load_balancer ? 1 : 0
  name                  = "${var.chain_name}-faucet-forwarding-rule-https"
  ip_protocol           = "TCP"
  load_balancing_scheme = "EXTERNAL_MANAGED"
  port_range            = "443"
  target                = google_compute_target_https_proxy.apps[0].id
  ip_address            = data.google_compute_global_address.faucet[0].address
}

resource "google_compute_global_forwarding_rule" "stats_http" {
  count = local.apps_load_balancer ? 1 : 0

  name                  = "${var.chain_name}-stats-forwarding-rule-http"
  ip_protocol           = "TCP"
  load_balancing_scheme = "EXTERNAL_MANAGED"
  port_range            = "80"
  target                = google_compute_target_http_proxy.apps[0].id
  ip_address            = data.google_compute_global_address.stats[0].address
}

resource "google_compute_global_forwarding_rule" "stats_https" {
  count = local.apps_load_balancer ? 1 : 0

  name                  = "${var.chain_name}-stats-forwarding-rule-https"
  ip_protocol           = "TCP"
  load_balancing_scheme = "EXTERNAL_MANAGED"
  port_range            = "443"
  target                = google_compute_target_https_proxy.apps[0].id
  ip_address            = data.google_compute_global_address.stats[0].address
}

module "spout_security_policies" {
  count  = var.apps.enable_faucet && local.apps_load_balancer && var.apps.enable_cloud_armor ? 1 : 0
  source = "./modules/google-cloud-armor"

  project_id          = var.project_id
  name                = "${var.chain_name}-apps-spout"
  description         = "Cloud Armor security policy for the ${var.chain_name} faucet"
  default_rule_action = "deny(403)"
  type                = "CLOUD_ARMOR"

  security_rules = {
    allow_whitelisted_ip_ranges = {
      action        = "allow"
      priority      = 999
      description   = "Allow whitelisted IP address ranges"
      src_ip_ranges = ["*"]
    }
  }

  custom_rules = {
    throttle = {
      action      = "throttle"
      priority    = 990
      description = "Limit requests per IP"
      expression  = "!inIpRange(origin.ip, '${local.monitoring_ip_range}')"
      rate_limit_options = {
        enforce_on_key                       = "IP"
        exceed_action                        = "deny(429)"
        rate_limit_http_request_count        = var.apps.faucet_max_hourly_requests
        rate_limit_http_request_interval_sec = 3600
      }
    }
  }
}

## The apps load balancer resources became conditional on apps.cloudflare_origin.remove_load_balancer.
moved {
  from = google_compute_firewall.allow_apps_external_http
  to   = google_compute_firewall.allow_apps_external_http[0]
}

moved {
  from = google_compute_health_check.otterscan
  to   = google_compute_health_check.otterscan[0]
}

moved {
  from = google_compute_health_check.stats
  to   = google_compute_health_check.stats[0]
}

moved {
  from = google_compute_backend_service.otterscan
  to   = google_compute_backend_service.otterscan[0]
}

moved {
  from = google_compute_backend_service.stats
  to   = google_compute_backend_service.stats[0]
}

moved {
  from = google_compute_url_map.apps_http_redirect
  to   = google_compute_url_map.apps_http_redirect[0]
}

moved {
  from = google_compute_url_map.apps
  to   = google_compute_url_map.apps[0]
}

moved {
  from = google_compute_managed_ssl_certificate.apps
  to   = google_compute_managed_ssl_certificate.apps[0]
}

moved {
  from = google_compute_target_http_proxy.apps
  to   = google_compute_target_http_proxy.apps[0]
}

moved {
  from = google_compute_target_https_proxy.apps
  to   = google_compute_target_https_proxy.apps[0]
}

moved {
  from = google_compute_global_forwarding_rule.otterscan_http
  to   = google_compute_global_forwarding_rule.otterscan_http[0]
}

moved {
  from = google_compute_global_forwarding_rule.otterscan_https
  to   = google_compute_global_forwarding_rule.otterscan_https[0]
}

moved {
  from = google_compute_global_forwarding_rule.stats_http
  to   = google_compute_global_forwarding_rule.stats_http[0]
}

moved {
  from = google_compute_global_forwarding_rule.stats_https
  to   = google_compute_global_forwarding_rule.stats_https[0]
}
