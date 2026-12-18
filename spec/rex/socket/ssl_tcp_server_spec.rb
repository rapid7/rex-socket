# -*- coding: binary -*-
require 'spec_helper'
require 'openssl'
require 'tempfile'

RSpec.describe Rex::Socket::SslTcpServer do
  let(:loopback) { '127.0.0.1' }

  def make_ssl_context
    key  = OpenSSL::PKey::RSA.new(2048)
    cert = OpenSSL::X509::Certificate.new.tap do |c|
      c.version   = 2
      c.serial    = 1
      c.subject   = OpenSSL::X509::Name.parse('/CN=test')
      c.issuer    = c.subject
      c.public_key = key.public_key
      c.not_before = Time.now - 1
      c.not_after  = Time.now + 3600
      c.sign(key, OpenSSL::Digest.new('SHA256'))
    end
    ctx           = OpenSSL::SSL::SSLContext.new
    ctx.key       = key
    ctx.cert      = cert
    ctx
  end

  def make_server(ctx = make_ssl_context)
    described_class.create(
      'LocalHost' => loopback,
      'LocalPort' => 0,
      'SSLContext' => ctx
    )
  end

  def make_client(port, ctx = nil)
    raw = TCPSocket.new(loopback, port)
    client_ctx = OpenSSL::SSL::SSLContext.new
    client_ctx.verify_mode = OpenSSL::SSL::VERIFY_NONE
    ssl = OpenSSL::SSL::SSLSocket.new(raw, client_ctx)
    ssl.connect
    ssl
  rescue => e
    raw&.close
    raise e
  end

  describe '#accept' do
    it 'completes the TLS handshake and returns an SSL-wrapped socket' do
      server = make_server
      port   = server.local_address.ip_port

      client_thread = Thread.new { make_client(port) }

      accepted = server.accept
      client   = client_thread.value

      expect(accepted).not_to be_nil
      expect(accepted).to respond_to(:sslsock)

      client.write('hello')
      expect(accepted.get_once).to eq('hello')
    ensure
      accepted&.close rescue nil
      client&.close   rescue nil
      server&.close   rescue nil
    end

    it 'accepts multiple sequential connections without raising NoMethodError' do
      server = make_server
      port   = server.local_address.ip_port

      3.times do
        client_thread = Thread.new { make_client(port) }
        accepted = server.accept
        client   = client_thread.value

        expect(accepted).not_to be_nil
        client.close   rescue nil
        accepted.close rescue nil
      end
    ensure
      server&.close rescue nil
    end

    it 'does not raise NoMethodError for sslsock during non-blocking TLS accept' do
      # Regression test for the bug where accept_nonblock retry paths called
      # self.sslsock (the server, which has no such method) instead of the
      # ssl local variable (the SSLSocket being accepted).
      server = make_server
      port   = server.local_address.ip_port

      client_thread = Thread.new { make_client(port) }

      accepted = server.accept
      expect(accepted).not_to be_nil

      client = client_thread.value
    ensure
      accepted&.close rescue nil
      client&.close   rescue nil
      server&.close   rescue nil
    end

    it 'returns nil and does not raise when a client connects but aborts the TLS handshake' do
      server = make_server
      port   = server.local_address.ip_port

      # Connect a raw TCP socket without doing TLS — the handshake will fail
      client_thread = Thread.new do
        raw = TCPSocket.new(loopback, port)
        raw.close
      end

      result = server.accept
      expect(result).to be_nil

      client_thread.join
    ensure
      server&.close rescue nil
    end
  end

  describe 'with a certificate file (SSLCert)' do
    def self_signed_cert(key)
      OpenSSL::X509::Certificate.new.tap do |c|
        c.version    = 2
        c.serial     = 1
        c.subject    = OpenSSL::X509::Name.parse('/CN=test')
        c.issuer     = c.subject
        c.public_key = key
        c.not_before = Time.now - 1
        c.not_after  = Time.now + 3600
        c.sign(key, OpenSSL::Digest.new('SHA256'))
      end
    end

    def make_server_with_cert_file(contents)
      file = Tempfile.new(['cert', '.pem'])
      file.write(contents)
      file.close
      described_class.create(
        'LocalHost' => loopback,
        'LocalPort' => 0,
        'SSLCert' => file.path
      )
    ensure
      file&.unlink
    end

    let(:rsa_key) { OpenSSL::PKey::RSA.new(2048) }

    it 'serves the certificate when the private key is an EC key in PKCS#8 format' do
      # rex-text is not a dependency of this gem, but makessl uses it
      unless defined?(Rex::Text)
        stub_const('Rex::Text', Module.new { def self.rand_text(length); 'A' * length; end })
      end
      key = OpenSSL::PKey::EC.generate('prime256v1')
      cert = self_signed_cert(key)
      server = make_server_with_cert_file(key.private_to_pem + cert.to_pem)
      port = server.local_address.ip_port

      client_thread = Thread.new { make_client(port) }
      accepted = server.accept
      client = client_thread.value

      expect(client.peer_cert.to_der).to eq(cert.to_der)
    ensure
      accepted&.close rescue nil
      client&.close   rescue nil
      server&.close   rescue nil
    end

    it 'raises an ArgumentError if the file does not contain a private key' do
      expect { make_server_with_cert_file(self_signed_cert(rsa_key).to_pem) }
        .to raise_error(ArgumentError, /does not contain a private key/)
    end

    it 'raises an ArgumentError if the file does not contain a certificate' do
      expect { make_server_with_cert_file(rsa_key.to_pem) }
        .to raise_error(ArgumentError, /does not contain a certificate/)
    end

    it 'raises an ArgumentError if the file is not in PEM format' do
      expect { make_server_with_cert_file("NAME=\"Linux\"\nID=linux\n") }
        .to raise_error(ArgumentError, /does not contain a private key/)
    end

    it 'raises an ArgumentError if the private key does not match the certificate' do
      other_key = OpenSSL::PKey::RSA.new(2048)

      expect { make_server_with_cert_file(other_key.to_pem + self_signed_cert(rsa_key).to_pem) }
        .to raise_error(ArgumentError, /does not match/)
    end
  end
end
