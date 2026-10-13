RSpec.describe DocumentsController do
  after { system("rm -rf #{Dir.tmpdir}/docs-*") }
end
