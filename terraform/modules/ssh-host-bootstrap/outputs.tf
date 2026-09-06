
output "known_hosts_paths" {
  description = "Written known_hosts file path, keyed by consumer identifier. Only enabled entries appear."
  value       = { for key, r in sshclient_known_host.this : key => r.known_hosts_path }
}
