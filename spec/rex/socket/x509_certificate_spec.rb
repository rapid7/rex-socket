# -*- coding: binary -*-
require 'spec_helper'
require 'openssl'

RSpec.describe Rex::Socket::X509Certificate do
  def self_signed_cert(key, cn: 'test')
    OpenSSL::X509::Certificate.new.tap do |c|
      c.version    = 2
      c.serial     = 1
      c.subject    = OpenSSL::X509::Name.parse("/CN=#{cn}")
      c.issuer     = c.subject
      c.public_key = key
      c.not_before = Time.now - 1
      c.not_after  = Time.now + 3600
      c.sign(key, OpenSSL::Digest.new('SHA256'))
    end
  end

  let(:rsa_key) { OpenSSL::PKey::RSA.new(2048) }
  let(:ec_key) { OpenSSL::PKey::EC.generate('prime256v1') }
  let(:rsa_cert) { self_signed_cert(rsa_key) }
  let(:ec_cert) { self_signed_cert(ec_key) }

  describe '.parse_pem' do
    {
      'an RSA key in PKCS#1 format' => -> { [rsa_key.to_pem, rsa_cert, OpenSSL::PKey::RSA] },
      'an RSA key in PKCS#8 format' => -> { [rsa_key.private_to_pem, rsa_cert, OpenSSL::PKey::RSA] },
      'an EC key in SEC1 format' => -> { [ec_key.to_pem, ec_cert, OpenSSL::PKey::EC] },
      'an EC key in PKCS#8 format' => -> { [ec_key.private_to_pem, ec_cert, OpenSSL::PKey::EC] }
    }.each do |description, fixture|
      it "parses #{description}" do
        key_pem, cert, key_class = instance_exec(&fixture)

        key, parsed_cert, chain = described_class.parse_pem(key_pem + cert.to_pem)

        expect(key).to be_a(key_class)
        expect(parsed_cert.to_der).to eq(cert.to_der)
        expect(parsed_cert.check_private_key(key)).to be(true)
        expect(chain).to be_nil
      end
    end

    it 'parses an Ed25519 key' do
      key = OpenSSL::PKey.generate_key('ED25519')

      parsed_key, = described_class.parse_pem(key.private_to_pem)

      expect(parsed_key.oid).to eq('ED25519')
      expect(parsed_key.private_to_der).to eq(key.private_to_der)
    end

    it 'treats additional certificates as the chain' do
      intermediate = self_signed_cert(OpenSSL::PKey::RSA.new(2048), cn: 'intermediate')

      _key, cert, chain = described_class.parse_pem(rsa_key.to_pem + rsa_cert.to_pem + intermediate.to_pem)

      expect(cert.to_der).to eq(rsa_cert.to_der)
      expect(chain.map(&:to_der)).to eq([intermediate.to_der])
    end

    it 'returns nil for the key if the file only contains a certificate' do
      key, cert, chain = described_class.parse_pem(rsa_cert.to_pem)

      expect(key).to be_nil
      expect(cert.to_der).to eq(rsa_cert.to_der)
      expect(chain).to be_nil
    end

    it 'returns nil for the certificate if the file only contains a key' do
      key, cert, chain = described_class.parse_pem(rsa_key.to_pem)

      expect(key).to be_a(OpenSSL::PKey::RSA)
      expect(cert).to be_nil
      expect(chain).to be_nil
    end

    it 'returns only nils for a file that is not PEM' do
      expect(described_class.parse_pem("NAME=\"Linux\"\nID=linux\n")).to eq([nil, nil, nil])
    end

    context 'with an encrypted private key' do
      # Without a password argument, OpenSSL would prompt for one on the console
      before { expect(OpenSSL::PKey).not_to receive(:read) }

      it 'raises an ArgumentError for a PKCS#8 key' do
        key_pem = rsa_key.private_to_pem(OpenSSL::Cipher.new('aes-256-cbc'), 'password')

        expect { described_class.parse_pem(key_pem + rsa_cert.to_pem) }.to raise_error(ArgumentError, /Encrypted private keys/)
      end

      it 'raises an ArgumentError for a key in the traditional format' do
        key_pem = rsa_key.to_pem(OpenSSL::Cipher.new('aes-256-cbc'), 'password')

        expect { described_class.parse_pem(key_pem + rsa_cert.to_pem) }.to raise_error(ArgumentError, /Encrypted private keys/)
      end
    end
  end
end
