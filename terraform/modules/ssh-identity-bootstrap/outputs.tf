
output "identity_key_private_paths" {
  description = "Written private key path, keyed by consumer identifier. Only enabled entries appear."
  value       = { for key, r in sshclient_identity_key.this : key => r.private_key_path }
}

output "identity_key_public_paths" {
  description = "Written public key path, keyed by consumer identifier. Only enabled entries appear."
  value       = { for key, r in sshclient_identity_key.this : key => r.public_key_path }
}

output "host_config_paths" {
  description = "Written ssh_config Host block file path, keyed by consumer identifier. Only enabled entries appear."
  value       = { for key, r in sshclient_host_config.this : key => r.config_path }
}

output "known_hosts_paths" {
  description = "known_hosts_file value this module resolved per host, keyed by consumer identifier. A caller MUST use the same map key in the known_host_hosts map of ssh-host-bootstrap so the two modules resolve the same path, unless the host entry sets its own known_hosts_path override."
  value       = local.known_hosts_paths
}
