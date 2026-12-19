# frozen_string_literal: true

require "test_helper"
require "sigstore/trusted_root"
require "base64"

class Sigstore::Internal::KeyTest < Test::Unit::TestCase
  KEY_DETAILS = Sigstore::Common::V1::PublicKeyDetails

  def setup
    @data = "sigstore trusted root key test"
  end

  def test_from_key_details_ecdsa_p256
    key = assert_key_verifies(KEY_DETAILS::PKIX_ECDSA_P256_SHA_256, generate_ec("prime256v1"), "SHA256")

    assert_equal "ecdsa", key.key_type
    assert_equal "ecdsa-sha2-nistp256", key.schema
  end

  def test_from_key_details_ecdsa_p384
    key = assert_key_verifies(KEY_DETAILS::PKIX_ECDSA_P384_SHA_384, generate_ec("secp384r1"), "SHA384")

    assert_equal "ecdsa", key.key_type
    assert_equal "ecdsa-sha2-nistp384", key.schema
  end

  def test_from_key_details_ecdsa_p521
    key = assert_key_verifies(KEY_DETAILS::PKIX_ECDSA_P521_SHA_512, generate_ec("secp521r1"), "SHA512")

    assert_equal "ecdsa", key.key_type
    assert_equal "ecdsa-sha2-nistp521", key.schema
  end

  def test_from_key_details_pkix_rsa_pkcs1v5
    key = assert_key_verifies(KEY_DETAILS::PKIX_RSA_PKCS1V5, OpenSSL::PKey::RSA.generate(2048), "SHA256")

    assert_equal "rsa", key.key_type
    assert_equal "rsa-pkcs1v15-sha256", key.schema
  end

  def test_from_key_details_pkix_rsa_pkcs1v15_sha256
    [
      KEY_DETAILS::PKIX_RSA_PKCS1V15_2048_SHA256,
      KEY_DETAILS::PKIX_RSA_PKCS1V15_3072_SHA256,
      KEY_DETAILS::PKIX_RSA_PKCS1V15_4096_SHA256
    ].each do |details|
      key = assert_key_verifies(details, OpenSSL::PKey::RSA.generate(2048), "SHA256")

      assert_equal "rsa", key.key_type
      assert_equal "rsa-pkcs1v15-sha256", key.schema
    end
  end

  def test_trusted_root_keeps_p384_and_pkix_rsa_tlog_keys
    cases = [
      ["PKIX_ECDSA_P384_SHA_384", generate_ec("secp384r1"), "SHA384", "ecdsa-sha2-nistp384"],
      ["PKIX_RSA_PKCS1V15_2048_SHA256", OpenSSL::PKey::RSA.generate(2048), "SHA256", "rsa-pkcs1v15-sha256"]
    ]
    json = {
      mediaType: "application/vnd.dev.sigstore.trustedroot+json;version=0.1",
      tlogs: cases.each_with_index.map do |(details, private_key, _digest, _schema), index|
        der = private_key.public_to_der
        {
          baseUrl: "https://rekor-#{index}.example",
          hashAlgorithm: "SHA2_256",
          publicKey: {
            rawBytes: Base64.strict_encode64(der),
            keyDetails: details,
            validFor: { start: "2024-01-01T00:00:00Z" }
          },
          logId: { keyId: Base64.strict_encode64(OpenSSL::Digest::SHA256.digest(der)) }
        }
      end
    }
    protobuf = Sigstore::TrustRoot::V1::TrustedRoot.decode_json(JSON.generate(json), registry: Sigstore::REGISTRY)
    keys = Sigstore::TrustedRoot.new(protobuf).rekor_keys

    assert_equal cases.map { |c| c[3] }, keys.map(&:schema)
    cases.each_with_index do |(_details, private_key, digest, schema), index|
      key = keys[index]
      assert_equal OpenSSL::Digest::SHA256.hexdigest(private_key.public_to_der), key.key_id
      signature = private_key.sign(digest, @data)
      assert key.verify("SHA256", signature, @data), "expected #{schema} log key to verify"
    end
  end

  def test_ecdsa_p384_rejects_mismatched_curve
    private_key = generate_ec("prime256v1")

    assert_raises(ArgumentError) do
      Sigstore::Internal::Key.from_key_details(KEY_DETAILS::PKIX_ECDSA_P384_SHA_384, private_key.public_to_der)
    end
  end

  private

  def generate_ec(curve)
    OpenSSL::PKey::EC.generate(curve)
  end

  def assert_key_verifies(key_details, private_key, digest)
    key_bytes = private_key.public_to_der
    key = Sigstore::Internal::Key.from_key_details(key_details, key_bytes)
    assert_not_nil key
    assert_equal OpenSSL::Digest::SHA256.hexdigest(key_bytes), key.key_id

    signature = private_key.sign(digest, @data)
    assert key.verify("SHA256", signature, @data)
    assert_false key.verify("SHA256", signature, "#{@data}!")

    keyring = Sigstore::Internal::Keyring.new(keys: [key])
    assert keyring.verify(key_id: key.key_id, signature: signature, data: @data)
    key
  end
end
