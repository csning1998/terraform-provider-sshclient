
output "known_hosts_paths" {
  description = "Written known_hosts file path, keyed by consumer identifier. Only enabled entries appear."
  value       = { for key, r in sshclient_known_host.this : key => r.known_hosts_path }
}

output "identity_key_paths" {
  description = "Written private key path, keyed by consumer identifier. Only enabled entries appear."
  value       = { for key, r in sshclient_identity_key.this : key => r.private_key_path }
}

output "config_paths" {
  description = "Written ssh_config Host block file path, keyed by consumer identifier. Only enabled entries appear."
  value       = { for key, r in sshclient_host_config.this : key => r.config_path }
}
