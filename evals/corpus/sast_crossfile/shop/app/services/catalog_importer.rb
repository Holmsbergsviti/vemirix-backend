require "net/http"

class CatalogImporter
  def self.download_feed(feed_url)
    Net::HTTP.get(URI(feed_url))
  end
end
