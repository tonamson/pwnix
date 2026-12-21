require 'sinatra'

class PostController
  def index
    render_template('posts.html')
  end
end

get "/posts", to: "posts#index"
post "/posts", to: "posts#create"
