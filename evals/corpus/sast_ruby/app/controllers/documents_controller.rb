require "net/http"
require "open3"

class DocumentsController < ApplicationController
  UPLOAD_DIR = Rails.root.join("storage", "uploads")

  def index
    @documents = Document.where("title LIKE '%#{params[:q]}%'").order(:created_at)
  end

  def by_owner
    @documents = Document.where(owner_id: params[:owner_id]).order(created_at: :desc)
  end

  def sorted
    @documents = Document.where("owner_id = ?", current_user.id).order(params[:sort])
  end

  def create
    @document = Document.new(params.require(:document).permit!)
    @document.save!
  end

  def update
    document = current_user.documents.find(params[:id])
    document.update!(params.require(:document).permit(:title, :body))
  end

  def convert
    format = params[:format]
    output = `pandoc -t #{format} #{UPLOAD_DIR}/in.md`
    render plain: output
  end

  def version
    stdout, _status = Open3.capture2("git", "rev-parse", "HEAD")
    render plain: stdout
  end

  def export
    system("git", "log", "--format=%H", "--", params[:path])
    head :no_content
  end

  def download
    send_file File.join(UPLOAD_DIR, params[:name])
  end

  def thumbnail
    name = File.basename(params[:name])
    send_file File.join(UPLOAD_DIR, "thumbs", name)
  end

  def preview
    body = Net::HTTP.get(URI.parse(params[:url]))
    render plain: body
  end

  def restore
    state = Marshal.load(Base64.decode64(params[:state]))
    render json: state
  end

  def login
    redirect_to params[:return_to]
  end

  def back
    redirect_to documents_path(page: params[:page])
  end

  def run_action
    @document = Document.find(params[:id])
    @document.public_send(params[:operation])
  end
end
