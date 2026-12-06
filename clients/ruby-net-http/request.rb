# One HTTPS request with net/http of Ruby. Exit 0 only for an HTTP answer.
require "net/http"
require "openssl"
require "uri"

puts "client: Ruby net/http #{RUBY_VERSION}; tls: #{OpenSSL::OPENSSL_LIBRARY_VERSION}"
begin
  uri = URI("#{ENV.fetch('PQTK_URL')}/#{ENV.fetch('PQTK_REQUEST_ID')}")
  http = Net::HTTP.new(uri.host, uri.port)
  http.use_ssl = true
  http.ca_file = ENV.fetch("PQTK_CA_FILE")
  http.open_timeout = 15
  http.read_timeout = 15
  response = http.get(uri.path)
  puts "http status: #{response.code}"
rescue StandardError => e
  puts "error: #{e.class}: #{e.message}"
  exit 1
end
