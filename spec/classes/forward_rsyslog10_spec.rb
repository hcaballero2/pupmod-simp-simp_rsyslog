require 'spec_helper'

# The fixtures load simp/rsyslog 11.x. These examples stand in a define shaped
# like simp/rsyslog 10.x's rsyslog::rule::remote, which has no use_tls
# parameter, to check that simp_rsyslog still compiles against 10.x.
describe 'simp_rsyslog' do
  on_supported_os.to_a.first(1).each do |os, os_facts|
    context "on #{os} with simp/rsyslog 10.x" do
      let(:facts) { os_facts }
      let(:params) { { forward_logs: true, log_servers: ['1.2.3.4'] } }
      let(:pre_condition) do
        <<~PP
          define rsyslog::rule::remote (
            $rule                          = undef,
            $dest                          = undef,
            $failover_log_servers          = undef,
            $dest_type                     = undef,
            $stream_driver_permitted_peers = undef,
            $stop_processing               = undef,
          ) {}
        PP
      end

      before(:each) do
        allow(File).to receive(:read).and_call_original
        allow(File).to receive(:read).with(%r{/rsyslog/metadata\.json\z}).and_return('{"name": "simp-rsyslog", "version": "10.1.1"}')
      end

      context 'with simp_rsyslog::forward::use_tls unset' do
        it { is_expected.to compile.with_all_deps }
      end

      context 'with simp_rsyslog::forward::use_tls set' do
        let(:hieradata) { 'simp_rsyslog_forward_use_tls_true' }

        it { is_expected.to compile.and_raise_error(%r{use_tls requires simp/rsyslog 11\.0\.0 or later, but 10\.1\.1 is installed}) }
      end
    end
  end
end
