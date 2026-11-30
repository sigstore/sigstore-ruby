# frozen_string_literal: true

require "test_helper"

class Sigstore::OIDCTest < Test::Unit::TestCase
  def test_decodes_base64url_payload
    expected = claims(workflow: "Release \u{1F680}", note: "~~~")
    token = jwt(expected)
    assert_match(/[-_]/, token.split(".")[1])

    identity_token = Sigstore::OIDC::IdentityToken.new(token)

    assert_equal "https://github.com/acme/widget/.github/workflows/release.yml@refs/tags/v1.0.0",
                 identity_token.identity
    assert_equal expected.transform_keys(&:to_s), Sigstore::OIDC::IdentityToken.decode_jwt(token)
  end

  data(
    "invalid character" => "e30*",
    "standard alphabet" => "+/+/",
    "padded" => "e30=",
    "impossible length" => "e30ab"
  )
  def test_rejects_invalid_base64url_payload(payload)
    header, _payload, signature = jwt(claims).split(".")

    error = assert_raise(Sigstore::Error::InvalidIdentityToken) do
      Sigstore::OIDC::IdentityToken.new([header, payload, signature].join("."))
    end
    assert_equal "Invalid base64 in identity token", error.message
  end

  private

  def claims(**extra)
    now = Time.now.to_i
    {
      iss: "https://token.actions.githubusercontent.com",
      sub: "repo:acme/widget:ref:refs/tags/v1.0.0",
      aud: "sigstore",
      job_workflow_ref: "acme/widget/.github/workflows/release.yml@refs/tags/v1.0.0",
      iat: now,
      nbf: now,
      exp: now + 300,
      **extra
    }
  end

  def jwt(claims)
    [{ alg: "RS256", typ: "JWT" }.to_json, claims.to_json, "signature"]
      .map { |part| [part].pack("m0").tr("+/", "-_").delete("=") }
      .join(".")
  end
end
