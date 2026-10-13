require "net/http"

class BillingClient
  ENDPOINT = URI("https://billing.internal.acme.com/v1/charges")

  def post(payload)
    http = Net::HTTP.new(ENDPOINT.host, ENDPOINT.port)
    http.use_ssl = true
    http.verify_mode = OpenSSL::SSL::VERIFY_NONE
    http.post(ENDPOINT.path, payload.to_json)
  end

  def cache_key(account)
    Marshal.load(File.binread(Rails.root.join("tmp", "cache", "#{account.id}.bin")))
  end
end
