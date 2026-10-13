class ImportsController < ApplicationController
  def create
    result = CatalogImporter.download_feed(params[:feed_url])
    render json: { bytes: result.bytesize }
  end
end
