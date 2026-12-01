require 'spec_helper_acceptance'

test_name 'simp_rsyslog profile'

describe 'simp_rsyslog' do
  hosts_with_role(hosts, 'rsyslog_server').each do |server|
    hosts_with_role(hosts, 'rsyslog_client').each do |client|
      context "#{client} logging to the remote syslog server #{server} with default forwarding" do
        let(:client_fqdn) { fact_on(client, 'fqdn') }
        let(:server_fqdn) { fact_on(server, 'fqdn') }
        let(:manifest) do
          <<~EOS
            include 'simp_rsyslog'
            include 'iptables'

            iptables::listen::tcp_stateful { 'allow_sshd':
              order => 8,
              trusted_nets => ['ALL'],
              dports => 22,
            }
          EOS
        end

        let(:client_hieradata) do
          <<~EOS
            ---
            simp_options::syslog::log_servers:
              - '#{server_fqdn}'

            simp_rsyslog::forward_logs: true
            rsyslog::pki: false
            rsyslog::enable_tls_logging: false
            simp_options::firewall: true
            iptables::rules::base::allow_ping: false
            iptables::firewalld::shim::log_denied: all
          EOS
        end

        let(:server_hieradata) do
          <<~EOS
            ---
            simp_options::syslog::log_servers:
              - '#{server_fqdn}'

            simp_rsyslog::is_server: true
            simp_rsyslog::forward_logs: false
            rsyslog::tcp_server: true
            rsyslog::tls_tcp_server: false
            rsyslog::pki: false
            rsyslog::trusted_nets:
              - 'ALL'
            simp_options::firewall: true
            iptables::precise_match: true
            iptables::rules::base::allow_ping: false
            iptables::firewalld::shim::log_denied: all
          EOS
        end

        let(:client_log_dir) { "/var/log/hosts/#{client_fqdn}" }

        it "configures server #{server} without errors" do
          set_hieradata_on(server, server_hieradata)
          apply_manifest_on(server, manifest, catch_failures: true)
        end

        it "configures #{server} idempotently" do
          apply_manifest_on(server, manifest, catch_changes: true)
        end

        it "configures client #{client} without errors" do
          set_hieradata_on(client, client_hieradata)
          apply_manifest_on(client, manifest, catch_failures: true)
        end

        it "configures #{client} idempotently" do
          apply_manifest_on(client, manifest, catch_changes: true)
        end

        it "collects #{client} firewall messages to host-specific, server, as well as client log files" do
          on(hosts.find { |x| x != client }, "ping -c 3 #{client.ip}", accept_all_exit_codes: true)
          result = on(server, "grep -l 'TYPE=8' #{client_log_dir}/{iptables,firewall}.log", accept_all_exit_codes: true)
          expect(result.stdout.strip).to match(%r{#{client_log_dir}/.+\.log})
          result = on(client, "grep -l 'TYPE=8' /var/log/{iptables,firewall}.log", accept_all_exit_codes: true)
          expect(result.stdout.strip).to match(%r{^/var/log/.+\.log$})
        end

        it "collects #{client} messages to host-specific, server logs, as well as client logs" do
          # Each entry in this array is [log_options, log_message, server_logfile, client_logfile]
          # server_logfile is the relative log file in the client-specific directory;
          #   when nil, this means the log is NOT forwarded.
          # client_logfile is the relative, local log file on the client;
          #   when nil, this means the log is dropped
          default_test_array = [
            [
              '-p local7.warning -t boot',
              'CLIENT_FORWARDED_BOOT_LOG',
              'boot.log',
              'secure',
            ],
            [
              '-p mail.info -t id1',
              'CLIENT_FORWARDED_ANY_MAIL_LOG',
              nil,
              'maillog',
            ],
            [
              '-p cron.warning -t cron',
              'CLIENT_FORWARDED_CRON_ANY_LOG',
              'cron.log',
              'cron',
            ],
            [
              '-p local4.emerg -t id2',
              'CLIENT_FORWARDED_ANY_EMERG_LOG',
              'emergency.log',
              'secure',
            ],
            [
              '-p local2.info -t sudosh',
              'CLIENT_FORWARDED_SUDOSH_LOG',
              'sudosh.log',
              'messages',
            ], # local='sudosh.log' when sudosh module used
            [
              '-p local2.info -t tlog',
              'CLIENT_FORWARDED_TLOG_LOG',
              'tlog.log',
              'messages',
            ], # local='tlog.log' when tlog module used
            [
              '-p local6.err -t httpd',
              'CLIENT_FORWARDED_HTTPD_ERR_LOG',
              'httpd_error.log',
              'secure',
            ], # local='httpd/error_log' when simp_apache is installed
            [
              '-p local6.warning -t httpd',
              'CLIENT_FORWARDED_HTTPD_NO_ERR_LOG',
              'httpd.log',
              'secure',
            ], # local='httpd/access_log' when simp_apache is installed
            [
              '-t dhcpd',
              'CLIENT_FORWARDED_DHCPD_LOG',
              nil,
              'messages',
            ], # local='dhcpd' when dhcp is installed
            [
              '-p local6.info -t snmpd',
              'CLIENT_FORWARDED_SNMPD_LOG',
              'snmpd.log',
              'secure',
            ], # local='snmpd.log' when snmpd is installed
            [
              '-p local6.notice -t aide',
              'CLIENT_FORWARDED_AIDE_LOG',
              'aide.log',
              'secure',
            ], # local='aide/aide.log' when aide is installed
            [
              '-p local6.err -t puppet-agent',
              'CLIENT_FORWARDED_PUPPET_AGENT_ERR_LOG',
              'puppet_agent_error.log',
              'puppet-agent-err.log',
            ],
            [
              '-p local6.warning -t puppet-agent',
              'CLIENT_FORWARDED_PUPPET_AGENT_NO_ERR_LOG',
              'puppet_agent.log',
              'puppet-agent.log',
            ],
            [
              '-p local6.err -t puppetserver',
              'CLIENT_FORWARDED_PUPPETSERVER_ERR_LOG',
              'puppetserver_error.log',
              'puppetserver-err.log',
            ],
            [
              '-p local6.warning -t puppetserver',
              'CLIENT_FORWARDED_PUPPETSERVER_NO_ERR_LOG',
              'puppetserver.log',
              'puppetserver.log',
            ],
            [
              '-p local5.notice -t audispd',
              'CLIENT_FORWARDED_AUDISPD_LOG',
              'auditd.log',
              nil,
            ], # locally defeated as already in /var/log/audit when real audispd message
            [
              '-t slapd_audit',
              'CLIENT_FORWARDED_SLAPD_AUDIT_LOG',
              nil,
              'slapd_audit.log',
            ],
            [
              '-p news.crit -t news',
              'CLIENT_FORWARDED_NEWS_CRIT_LOG',
              nil,
              'spooler',
            ], # syslog module FIXME also appears in messages
            [
              '-p uucp.crit -t uucp',
              'CLIENT_FORWARDED_UUCP_CRIT_LOG',
              nil,
              'spooler',
            ], # syslog module FIXME also appears in messages, locally
            [
              '-t sudo',
              'CLIENT_FORWARDED_SUDO_LOG',
              'secure.log',
              'secure',
            ],
            [
              '-t auditd',
              'CLIENT_FORWARDED_AUDITD_LOG',
              'secure.log',
              'secure',
            ],
            [
              '-t audit',
              'CLIENT_FORWARDED_AUDIT_LOG',
              'secure.log',
              'secure',
            ],
            [
              '-t yum',
              'CLIENT_FORWARDED_YUM_LOG',
              'secure.log',
              'secure',
            ],
            [
              '-t systemd',
              'CLIENT_FORWARDED_SYSTEMD_LOG',
              'secure.log',
              'secure',
            ],
            [
              '-t crond',
              'CLIENT_FORWARDED_CROND_LOG',
              'secure.log',
              'secure',
            ],
            [
              '-p authpriv.warning -t auth',
              'CLIENT_FORWARDED_AUTHPRIV_ANY_LOG',
              'secure.log',
              'secure',
            ],
            [
              '-p local6.info -t id3',
              'CLIENT_FORWARDED_LOCAL6_ANY_LOG',
              'secure.log',
              'secure',
            ],
          ]

          # send the messages
          default_test_array.each do |options, message, _logfile|
            on(client, "logger #{options} #{message}")
          end

          wait_for_log_message(server, File.join(client_log_dir, default_test_array[-1][2]),
            default_test_array[-1][1])

          # verify messages are forwarded and persisted, as appropriate
          default_test_array.each do |_options, message, server_logfile, client_logfile|
            if server_logfile
              # Ensure message ended up in the intended log.
              result = on(server, "grep -Rl '#{message}' #{client_log_dir}")
              expect(result.stdout.strip).to eq("#{client_log_dir}/#{server_logfile}")
            else
              # Ensure message is not forwarded.
              on(server, "grep -Rl '#{message}' #{client_log_dir}", acceptable_exit_codes: [1])
            end
            if client_logfile
              # Ensure messages are still logged on the client
              result = on(client, "grep -l '#{message}' /var/log/#{client_logfile}")
              if ['CLIENT_FORWARDED_NEWS_CRIT_LOG', 'CLIENT_FORWARDED_UUCP_CRIT_LOG'].include?(message)
                # logged to /var/log/spooler AND /var/log/messages because of syslog module bug
                expect(result.stdout.strip).to match(%r{/var/log/#{client_logfile}})
              else
                expect(result.stdout.strip).to eq("/var/log/#{client_logfile}")
              end
            else
              # Ensure dropped message (e.g., duplicate auditd messages)
              # are not logged on the client.
              #
              # Use `grep -r` (do NOT dereference symlinks) rather than
              # `grep -R`: some base images (notably the container images
              # used under docker/podman) ship a dangling /var/log/README
              # symlink. `grep -R` follows it, fails to stat the target, and
              # returns exit code 2 even when the message is genuinely
              # absent, producing a false failure. `grep -r` skips the
              # symlink and returns 1 (no match), matching the other
              # /var/log search in this suite.
              on(client, "grep -rl '#{message}' /var/log", acceptable_exit_codes: [1])
            end
          end
        end

        # Each setting is independently enforceable: un-enforcing
        # forward_logs leaves the rule an earlier run wrote, and false
        # removes it.
        context 'when forward_logs is no longer set' do
          let(:forward_rule) { '/etc/rsyslog.simp.d/10_simp_remote/99_simp_rsyslog_profile_remote.conf' }
          # simp:defaults purges the rule directory, which would remove the
          # rule whatever forward_logs says.
          let(:no_purge) { "rsyslog::config::purge_rule_dir: false\n" }

          it "leaves the forwarding rule on #{client}" do
            set_hieradata_on(client, client_hieradata.sub(%r{^simp_rsyslog::forward_logs: true\n}, no_purge))
            apply_manifest_on(client, manifest, catch_failures: true)
            apply_manifest_on(client, manifest, catch_changes: true)
            on(client, "test -f #{forward_rule}")
          end

          it "removes the forwarding rule from #{client} when forward_logs is false" do
            set_hieradata_on(client, client_hieradata.sub(%r{^simp_rsyslog::forward_logs: true\n}, "simp_rsyslog::forward_logs: false\n#{no_purge}"))
            apply_manifest_on(client, manifest, catch_failures: true)
            apply_manifest_on(client, manifest, catch_changes: true)
            on(client, "test ! -e #{forward_rule}")
          end
        end
      end
    end
  end
end
