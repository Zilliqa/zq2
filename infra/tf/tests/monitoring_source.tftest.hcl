# ABOUTME: Plan-only tests for the monitoring probe source allowed on the node health and JSON-RPC ports.
# ABOUTME: Uses a mocked google provider, so it needs no GCP credentials: run `terraform init && terraform test` in infra/tf.

mock_provider "google" {
  mock_data "google_compute_subnetwork" {
    defaults = {
      network = "projects/prj-test/global/networks/test-network"
    }
  }
}

variables {
  project_id           = "prj-test"
  chain_name           = "zq2-test"
  subdomain            = "zq2-test.zilliqa.com"
  vpc_main_subnet_name = "sb-test"
  apps = {
    enable_faucet = false
  }
}

run "probes_come_from_the_prod_apps_cluster" {
  command = plan

  # The Prometheus exporters run on gke-p-prod-apps-03-ase1 and leave through the prod-apps Cloud NAT static IP.
  assert {
    condition     = google_compute_firewall.allow_monitor_healthcheck.source_ranges == toset(["35.186.150.15/32"])
    error_message = "Node health (8080) is open to the prod-apps NAT egress only"
  }

  assert {
    condition     = contains(tolist(google_compute_firewall.allow_jsonrpc_from_iap.source_ranges), "35.186.150.15/32")
    error_message = "Node JSON-RPC (4202) is open to the prod-apps NAT egress"
  }
}

run "released_ips_are_gone" {
  command = plan

  # Former NAT egress IPs, released: 34.87.144.189 (devops-services) and 35.247.163.197 (prod-apps, auto-allocated).
  assert {
    condition = alltrue([
      for ip in ["34.87.144.189/32", "35.247.163.197/32"] : alltrue([
        !contains(tolist(google_compute_firewall.allow_monitor_healthcheck.source_ranges), ip),
        !contains(tolist(google_compute_firewall.allow_jsonrpc_from_iap.source_ranges), ip),
        !contains(tolist(google_compute_firewall.allow_api_external_http.source_ranges), ip),
      ])
    ])
    error_message = "Released NAT IPs must not be allowed anywhere"
  }
}
