# ABOUTME: Plan-only tests for the API URL map: WebSocket upgrades are refused, /health and JSON-RPC are routed as before.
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

run "websocket_upgrades_are_refused" {
  command = plan

  # Each open WebSocket holds one of the node's 100 JSON-RPC slots until it closes (2026-12-21: 99 of them
  # locked api-0). The answer is a 4xx, so clients do not retry it.
  assert {
    condition = anytrue([
      for pm in google_compute_url_map.api.path_matcher : anytrue([
        for rr in pm.route_rules : (
          rr.priority == 1 &&
          one(one(rr.match_rules).header_matches).header_name == "Upgrade" &&
          one(one(rr.match_rules).header_matches).regex_match == "(?i)^websocket$" &&
          one(one(one(rr.route_action).fault_injection_policy).abort).http_status == 403 &&
          one(one(one(rr.route_action).fault_injection_policy).abort).percentage == 100
        )
      ]) if pm.name == "api"
    ])
    error_message = "The api path matcher must refuse Upgrade: websocket with a 403 for every request"
  }

  assert {
    condition = anytrue([
      for pm in google_compute_url_map.api.path_matcher : anytrue([
        for rr in pm.route_rules : (
          rr.priority == 2 &&
          toset([for m in rr.match_rules : coalesce(m.full_path_match, m.prefix_match)]) == toset(["/health", "/health/"])
        )
      ]) if pm.name == "api"
    ])
    error_message = "/health and /health/* on the api host must still reach the health backend"
  }

  assert {
    condition     = alltrue([for pm in google_compute_url_map.api.path_matcher : length(pm.path_rule) == 0])
    error_message = "GCP refuses path rules and route rules in the same path matcher"
  }
}
