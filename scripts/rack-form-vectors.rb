# Adds Rack's reading of each written form to the vectors of TestFormVectors
# (provider/sdk/httpproxy/form_test.go, which says how to run it).
#
# Usage: ruby scripts/rack-form-vectors.rb <unpacked rack gem> <form_vectors.json>
require 'json'
$LOAD_PATH.unshift(File.join(ARGV.fetch(0), 'lib'))
require 'rack'

path = ARGV.fetch(1)
app = Rack::MethodOverride.new(->(env) { [200, {}, [env['REQUEST_METHOD']]] })
base64 = ->(s) { [s.b].pack('m0') }

vectors = JSON.parse(File.read(path)).each do |v|
  next unless v['written']

  body = v['written'].unpack1('m0')
  env = lambda do
    Rack::MockRequest.env_for('/', method: 'POST', input: body,
                                   'CONTENT_TYPE' => 'multipart/form-data; boundary=new',
                                   'CONTENT_LENGTH' => body.bytesize.to_s)
  end
  fields = Rack::Request.new(env.call).POST.map do |name, value|
    next [name, { 'content' => base64.call(value) }] unless value.is_a?(Hash)

    file = { 'file' => true, 'filename' => value[:filename].dup.force_encoding('UTF-8'), 'type' => value[:type] }
    [name, file.compact.merge('content' => base64.call(value[:tempfile].read))]
  end
  v['rack'] = { 'version' => Rack.release, 'method' => app.call(env.call)[2][0], 'fields' => fields.to_h }
end

File.write(path, "[\n#{vectors.map { |v| JSON.generate(v) }.join(",\n")}\n]\n")
