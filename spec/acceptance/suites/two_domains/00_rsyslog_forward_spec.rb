require 'spec_helper_acceptance'

test_name 'simp_rsyslog profile'

describe 'simp_rsyslog' do
  let(:manifest) do
    <<-EOS
      include 'simp_rsyslog'
      include 'iptables'

      iptables::listen::tcp_stateful { 'allow_sshd':
        order => 8,
        trusted_nets => ['ALL'],
        dports => 22,
      }
    EOS
  end
  let(:server1_fqdn) { fact_on(first_log_server, 'fqdn') }
  let(:server2_fqdn) { fact_on(second_log_server, 'fqdn') }
  let(:server_hieradata) do
    {
      'simp_options::syslog::log_servers'                                   => [server1_fqdn.to_s, server2_fqdn.to_s],
      'iptables::precise_match'                                             => true,
      'rsyslog::app_pki_external_source'                                    => '/etc/pki/simp-testing/pki',
      'rsyslog::pki'                                                        => true,
      'rsyslog::trusted_nets'                                               => ['ALL'],
      'simp_rsyslog::is_server'                                             => true,
      'simp_rsyslog::forward_logs'                                          => false,
      'simp_options::firewall'                                              => true,
      'rsyslog::tcp_server'                                                 => true,
      'rsyslog::tls_tcp_server'                                             => true,
      # Need to let log servers accept from different domains.  The default
      # is just the domain of the log server.
      'rsyslog::config::tls_input_tcp_server_stream_driver_permitted_peers' => ['*.wayout.org', '*.my.domain'],
    }
  end

  let(:first_log_server) { hosts_with_role(hosts, 'rsyslog_server1').first }
  let(:second_log_server) { hosts_with_role(hosts, 'rsyslog_server2').first }

  # Set up the servers first so they can both receive from the clients
  hosts_with_role(hosts, 'rsyslog_server').each do |server|
    it "configures server #{server} without errors" do
      set_hieradata_on(server, server_hieradata)
      apply_manifest_on(server, manifest, catch_failures: true)
      # Need to run twice, once to install and set fact and then configure
      apply_manifest_on(server, manifest, catch_failures: true)
    end

    it "configures #{server} idempotently" do
      apply_manifest_on(server, manifest, catch_changes: true)
    end
  end

  hosts_with_role(hosts, 'rsyslog_server').each do |server|
    hosts_with_role(hosts, 'rsyslog_client').each do |client|
      context "#{client} logging to the remote syslog server #{server} with default forwarding" do
        let(:client_fqdn) { fact_on(client, 'fqdn') }
        let(:client_hieradata) do
          {
            'simp_options::syslog::log_servers' => [server1_fqdn.to_s, server2_fqdn.to_s],
            'rsyslog::app_pki_external_source'  => '/etc/pki/simp-testing/pki',
            'rsyslog::pki'                      => true,
            'rsyslog::enable_tls_logging'       => true,
            'simp_rsyslog::forward_logs'        => true,
          }
        end

        let(:client_log_dir) { "/var/log/hosts/#{client_fqdn}" }

        it "configures client #{client} without errors" do
          set_hieradata_on(client, client_hieradata)
          apply_manifest_on(client, manifest, catch_failures: true)
          # Need to run twice, once to install and set fact and then configure
          apply_manifest_on(client, manifest, catch_failures: true)
        end

        it "configures #{client} idempotently" do
          apply_manifest_on(client, manifest, catch_changes: true)
        end

        it "collects #{client} messages to host-specific, server logs, as well as client logs" do
          # Each entry in this array is [log_options, log_message, server_logfile]
          # server_logfile is the relative log file in the client-specific directory
          default_test_array = [
            ['-p local4.emerg -t id2', 'FORWARDED_ANY_EMERG_LOG', 'emergency.log'],
            ['-p local6.err -t puppet-agent', 'FORWARDED_PUPPET_AGENT_ERR_LOG', 'puppet_agent_error.log'],
            ['-p local6.warning -t puppet-agent', 'FORWARDED_PUPPET_AGENT_NO_ERR_LOG', 'puppet_agent.log'],
            ['-p local6.err -t puppetserver', 'FORWARDED_PUPPETSERVER_ERR_LOG', 'puppetserver_error.log'],
            ['-p local6.warning -t puppetserver', 'FORWARDED_PUPPETSERVER_NO_ERR_LOG', 'puppetserver.log'],
          ]

          # send the messages
          default_test_array.each do |options, message, _server_logfile|
            on(client, "logger #{options} #{message}")
          end

          wait_for_log_message(
            server,
            File.join(
              client_log_dir,
              default_test_array[-1][2],
            ),
            default_test_array[-1][1],
          )

          # verify messages are forwarded and persisted
          default_test_array.each do |_options, message, server_logfile|
            # Ensure message ended up in the intended log.
            result = on(server, "grep -Rl '#{message}' #{client_log_dir}")
            expect(result.stdout.strip).to eq("#{client_log_dir}/#{server_logfile}")
          end
        end
      end
    end
  end

  hosts_with_role(hosts, 'rsyslog_client').each do |client|
    context "#{client} forwarding over TLS without rsyslog::enable_tls_logging" do
      let(:client_fqdn) { fact_on(client, 'fqdn') }
      let(:rule_file) { '/etc/rsyslog.simp.d/10_simp_remote/99_simp_rsyslog_profile_remote.conf' }
      let(:base_hieradata) do
        {
          'simp_options::syslog::log_servers' => [server1_fqdn.to_s, server2_fqdn.to_s],
          'rsyslog::app_pki_external_source'  => '/etc/pki/simp-testing/pki',
          'rsyslog::pki'                      => true,
          'simp_rsyslog::forward_logs'        => true,
        }
      end

      def expect_tls_rule(host, file)
        content = file_contents_on(host, file)
        expect(content).to include('StreamDriverPermittedPeers=')
        expect(content).to include('port="6514"')
        expect(content).not_to include('StreamDriver="ptcp"')
      end

      it 'keeps an existing TLS rule on TLS when rsyslog::enable_tls_logging is unset' do
        set_hieradata_on(client, base_hieradata)
        apply_manifest_on(client, manifest, catch_failures: true)
        expect_tls_rule(client, rule_file)
      end

      it 'forwards a new rule over TLS when simp_rsyslog::forward::use_tls is true' do
        on(client, "rm -f #{rule_file}")
        set_hieradata_on(client, base_hieradata.merge('simp_rsyslog::forward::use_tls' => true))
        apply_manifest_on(client, manifest, catch_failures: true)
        expect_tls_rule(client, rule_file)
        apply_manifest_on(client, manifest, catch_changes: true)

        on(client, 'logger -p local4.emerg -t id2 FORWARDED_USE_TLS_LOG')
        wait_for_log_message(
          first_log_server,
          "/var/log/hosts/#{client_fqdn}/emergency.log",
          'FORWARDED_USE_TLS_LOG',
        )
      end

      it 'keeps the rule on TLS when simp_rsyslog::forward::use_tls is unset again' do
        set_hieradata_on(client, base_hieradata)
        apply_manifest_on(client, manifest, catch_changes: true)
        expect_tls_rule(client, rule_file)
      end

      it 'switches the rule to plain text when simp_rsyslog::forward::use_tls is false' do
        set_hieradata_on(client, base_hieradata.merge('simp_rsyslog::forward::use_tls' => false))
        apply_manifest_on(client, manifest, catch_failures: true)
        content = file_contents_on(client, rule_file)
        expect(content).to include('StreamDriver="ptcp"')
        expect(content).to include('port="514"')
        expect(content).not_to include('StreamDriverPermittedPeers=')
        apply_manifest_on(client, manifest, catch_changes: true)
      end
    end
  end
end
