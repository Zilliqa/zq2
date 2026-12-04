# ABOUTME: Plan-only tests for apps.stats_only_load_balancer: a GCP load balancer for stats alone, Otterscan on Cloudflare.
# ABOUTME: Uses a mocked google provider, so it needs no GCP credentials: run `terraform init && terraform test` in infra/tf.

mock_provider "google" {
  # Known values at plan time, so the certificate map attachment and the DNS record output can be asserted.
  override_during = plan

  mock_data "google_compute_subnetwork" {
    defaults = {
      network = "projects/prj-test/global/networks/test-network"
    }
  }

  mock_resource "google_certificate_manager_certificate_map" {
    defaults = {
      id = "projects/prj-test/locations/global/certificateMaps/zq2-test-stats"
    }
  }

  mock_resource "google_certificate_manager_dns_authorization" {
    defaults = {
      dns_resource_record = [{
        name = "_acme-challenge.stats.zq2-test.zilliqa.com."
        type = "CNAME"
        data = "0123abcd.1.authorize.certificatemanager.goog."
      }]
    }
  }
}

variables {
  project_id           = "prj-test"
  chain_name           = "zq2-test"
  subdomain            = "zq2-test.zilliqa.com"
  vpc_main_subnet_name = "sb-test"
  apps = {
    enable_faucet        = false
    generate_external_ip = true
    cloudflare_origin = {
      enabled     = true
      ipv4_ranges = ["173.245.48.0/20"]
    }
    stats_only_load_balancer = true
  }
}

run "stats_only_load_balancer_drops_otterscan" {
  command = plan

  assert {
    condition = alltrue([
      length(google_compute_global_forwarding_rule.otterscan_http) == 0,
      length(google_compute_global_forwarding_rule.otterscan_https) == 0,
      length(google_compute_backend_service.otterscan) == 0,
      length(google_compute_health_check.otterscan) == 0,
      length(data.google_compute_global_address.otterscan) == 0,
      length(google_compute_managed_ssl_certificate.apps) == 0,
    ])
    error_message = "The stats-only load balancer must not carry Otterscan or the classic certificate"
  }

  assert {
    condition = alltrue([
      length(google_compute_global_forwarding_rule.stats_http) == 1,
      length(google_compute_global_forwarding_rule.stats_https) == 1,
      length(google_compute_backend_service.stats) == 1,
      length(google_compute_health_check.stats) == 1,
      length(google_compute_target_http_proxy.apps) == 1,
      length(google_compute_target_https_proxy.apps) == 1,
    ])
    error_message = "Stats must keep its load balancer, plain HTTP included (agents use ws:// on port 80)"
  }

  assert {
    condition     = length(google_compute_firewall.allow_apps_cloudflare) == 1
    error_message = "Otterscan still needs the Cloudflare origin firewall rule"
  }

  assert {
    condition     = one(google_compute_firewall.allow_apps_external_http[0].allow).ports == tolist(["3000"])
    error_message = "The load balancer firewall rule must only open the stats port"
  }

  assert {
    condition = (
      length(google_compute_url_map.apps[0].host_rule) == 1 &&
      one(google_compute_url_map.apps[0].host_rule).hosts == toset(["stats.zq2-test.zilliqa.com"])
    )
    error_message = "The URL map must route stats only"
  }
}

run "stats_only_load_balancer_uses_a_dns_authorized_certificate" {
  command = plan

  assert {
    condition     = google_certificate_manager_dns_authorization.stats[0].domain == "stats.zq2-test.zilliqa.com"
    error_message = "The DNS authorization must cover the stats host"
  }

  assert {
    condition = (
      one(google_certificate_manager_certificate.stats[0].managed).domains == tolist(["stats.zq2-test.zilliqa.com"]) &&
      google_certificate_manager_certificate_map_entry.stats[0].hostname == "stats.zq2-test.zilliqa.com"
    )
    error_message = "The certificate and its map entry must cover exactly the stats host"
  }

  assert {
    condition     = google_compute_target_https_proxy.apps[0].certificate_map == "//certificatemanager.googleapis.com/projects/prj-test/locations/global/certificateMaps/zq2-test-stats"
    error_message = "The HTTPS proxy must serve the stats certificate through the certificate map"
  }

  assert {
    condition = output.stats_dns_authorization == {
      name    = "_acme-challenge.stats.zq2-test.zilliqa.com"
      type    = "CNAME"
      content = "0123abcd.1.authorize.certificatemanager.goog"
    }
    error_message = "The output must give the authorization CNAME without trailing dots, ready for a Cloudflare record"
  }
}

run "stats_backend_keeps_websockets_open" {
  command = plan

  assert {
    condition     = google_compute_backend_service.stats[0].timeout_sec == 86400
    error_message = "The stats backend timeout caps websocket lifetime, so it must be a day, not the 30 s default"
  }
}

run "full_load_balancer_is_unchanged" {
  command = plan

  variables {
    apps = {
      enable_faucet = false
    }
  }

  assert {
    condition = alltrue([
      length(google_compute_managed_ssl_certificate.apps) == 1,
      length(google_certificate_manager_dns_authorization.stats) == 0,
      length(google_certificate_manager_certificate.stats) == 0,
      length(google_certificate_manager_certificate_map.stats) == 0,
      length(google_certificate_manager_certificate_map_entry.stats) == 0,
      length(google_compute_global_forwarding_rule.otterscan_https) == 1,
    ])
    error_message = "Without stats_only_load_balancer the apps load balancer keeps Otterscan and the classic certificate"
  }

  assert {
    condition     = one(google_compute_firewall.allow_apps_external_http[0].allow).ports == tolist(["80", "8080", "3000"])
    error_message = "The full load balancer firewall rule must keep its ports"
  }

  assert {
    condition     = output.stats_dns_authorization == null
    error_message = "There is no DNS authorization record without stats_only_load_balancer"
  }
}

run "stats_only_requires_cloudflare_origin" {
  command = plan

  variables {
    apps = {
      enable_faucet            = false
      stats_only_load_balancer = true
    }
  }

  expect_failures = [var.apps]
}

run "stats_only_conflicts_with_remove_load_balancer" {
  command = plan

  variables {
    apps = {
      enable_faucet        = false
      generate_external_ip = true
      cloudflare_origin = {
        enabled              = true
        ipv4_ranges          = ["173.245.48.0/20"]
        remove_load_balancer = true
      }
      stats_only_load_balancer = true
    }
  }

  expect_failures = [var.apps]
}

run "stats_only_rejects_the_faucet" {
  command = plan

  variables {
    apps = {
      enable_faucet        = true
      generate_external_ip = true
      cloudflare_origin = {
        enabled     = true
        ipv4_ranges = ["173.245.48.0/20"]
      }
      stats_only_load_balancer = true
    }
  }

  expect_failures = [var.apps]
}

run "stats_only_rejects_alternative_stats_domains" {
  command = plan

  variables {
    apps = {
      enable_faucet        = false
      generate_external_ip = true
      cloudflare_origin = {
        enabled     = true
        ipv4_ranges = ["173.245.48.0/20"]
      }
      alternative_ssl_domains = {
        stats = ["stats.example.com"]
      }
      stats_only_load_balancer = true
    }
  }

  expect_failures = [var.apps]
}
