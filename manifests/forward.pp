# **NOTE: THIS IS A [PRIVATE](https://github.com/puppetlabs/puppetlabs-stdlib#assert_private) CLASS**
#
# @summary Forward Rsyslog logs to remote servers
#
# @param order
#   The shell-glob-based ordering for the rule
#
# @param dest_type
#   The protocol to use when forwarding to the remote log server
#
#   * ``use_tls`` only applies to ``tcp``. ``udp`` is always plain text.
#   * ``relp`` does not currently produce a working rule; see
#     https://github.com/simp/pupmod-simp-rsyslog/issues/253
#
# @param stop_processing
#   Do not continue processing additional Rsyslog rules after the logs have
#   been sent to the remote server.
#
#   * In general, you will **not** want to have this set since you will not have
#     any of the matching logs written to local disk. However, this may be
#     appropriate for ephemeral systems, systems with very slow disks, or
#     systems where you want a minimum of log information to be captured
#     locally.
#
# @param use_tls
#   Whether the forwarding rule sends logs over TLS
#
#   * ``true`` forwards over TLS on port 6514 unless a port is given in the
#     server name. The certificates come from ``rsyslog::pki``; with
#     ``rsyslog::pki`` false, place them in ``rsyslog::app_pki_dir`` yourself.
#   * ``false`` forwards in plain text, on port 514 unless a port is given.
#   * undef (the default) leaves the choice to ``rsyslog::rule::remote``: it
#     follows ``rsyslog::enable_tls_logging``, and when that is also unset it
#     keeps the TLS state of the rule's existing file. A new rule with
#     neither set forwards in plain text.
#   * Requires ``simp/rsyslog`` 11.0.0 or later when set, and compilation
#     fails with older versions. On older versions, leave it unset and use
#     ``rsyslog::enable_tls_logging`` instead.
#
# @param permitted_peers
#   If TLS is being used, ``permitted_peers`` sets the StreamDriverPermittedPeers
#   directive in the forwarding rule actions for the remote rsyslog servers.
#   When ``undef``, the default value computed by
#   ``rsyslog::rule::remote::stream_driver_permitted_peers`` is used.
#
#   * You will need to set this value if any IP addresses appear in
#     ``simp_rsyslog::log_servers`` or ``simp_rsyslog::failover_servers`` AND
#     one or more of those servers is not in the same domain as the client.
#
#   * StreamDriverPermittedPeers is used to verify servers from the CN,
#     AltDNSname, or fingerprint of the certificate.
#
#   * Rsyslog expects a comma separated list. For example:
#     "*.my.domain,server1.my.other.domain"
#
#   @see https://www.rsyslog.com/doc/v8-stable/configuration/modules/omfwd.html
#   for more information on how to set this.
#
# @param rsyslog_version
#   The installed simp/rsyslog version, read from the module's metadata. With
#   11.0.0 or later, ``simp_rsyslog::forward_logs`` set to ``false`` removes
#   the forwarding rule, and ``use_tls`` can be set.
#
# @author https://github.com/simp/pupmod-simp-simp_rsyslog/graphs/contributors
#
class simp_rsyslog::forward (
  Integer                  $order           = 99,
  Enum['tcp','udp','relp'] $dest_type       = 'tcp',
  Boolean                  $stop_processing = false,
  Optional[Boolean]        $use_tls         = undef,
  Optional[String]         $permitted_peers = undef,
  String[1]                $rsyslog_version = load_module_metadata('rsyslog')['version'],
) {
  assert_private()

  $_rule_name = "${order}_simp_rsyslog_profile_remote"

  unless $simp_rsyslog::forward_logs {
    # simp/rsyslog 11 no longer purges its rule directory by default, so the
    # forwarding rule an earlier run wrote has to be removed by name. Older
    # versions purge it and have no `ensure`.
    if versioncmp($rsyslog_version, '11.0.0') >= 0 {
      rsyslog::rule::remote { $_rule_name:
        ensure => 'absent',
      }
    }
    return()
  }

  if empty($simp_rsyslog::log_servers) {
    fail('You must specify ::simp_rsyslog::log_servers when attempting to forward logs')
  }

  if  $simp_rsyslog::is_server and $simp_rsyslog::enable_warning {
    warning("Possible log forwarding loop. Log forwarding is enable on a log server, ${facts['networking']['fqdn']}.  Make sure the log server and its aliases are not in the list of log servers, ${simp_rsyslog::log_servers}, or fail over servers, ${simp_rsyslog::failover_log_servers}.  To disable this message set ::simp_rsyslog::enable_warning to false for this server.")
  }

  # Only passed when set: ``use_tls`` doesn't exist before simp/rsyslog 11.0.0
  if $use_tls =~ Boolean and versioncmp($rsyslog_version, '11.0.0') < 0 {
    fail("simp_rsyslog::forward::use_tls requires simp/rsyslog 11.0.0 or later, but ${rsyslog_version} is installed. Leave it unset and use rsyslog::enable_tls_logging instead.")
  }

  $_tls_params = $use_tls ? {
    undef   => {},
    default => { 'use_tls' => $use_tls },
  }

  rsyslog::rule::remote { $_rule_name:
    rule                          => $simp_rsyslog::security_relevant_logs,
    dest                          => $simp_rsyslog::log_servers,
    failover_log_servers          => $simp_rsyslog::failover_log_servers,
    dest_type                     => $dest_type,
    stream_driver_permitted_peers => $permitted_peers,
    stop_processing               => $stop_processing,
    *                             => $_tls_params,
  }
}
