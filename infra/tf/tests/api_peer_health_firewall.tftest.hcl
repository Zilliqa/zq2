# ABOUTME: Plan-only test for the firewall rule that lets the API nodes read each other's /health.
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

run "api_nodes_read_each_others_health" {
  command = plan

  assert {
    condition     = google_compute_firewall.allow_api_peer_health.name == "zq2-test-api-allow-peer-health"
    error_message = "The name matches the rule created by hand on mainnet, so it can be imported"
  }

  assert {
    condition     = google_compute_firewall.allow_api_peer_health.source_tags == toset(["zq2-test-api"])
    error_message = "Only API nodes may connect"
  }

  assert {
    condition     = google_compute_firewall.allow_api_peer_health.target_tags == toset(["zq2-test-api"])
    error_message = "Only API nodes are opened"
  }

  assert {
    condition     = one(google_compute_firewall.allow_api_peer_health.allow).ports == tolist(["8080"])
    error_message = "Only the health check port is opened"
  }
}
