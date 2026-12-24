class OnepwMcp < Formula
  desc "Unofficial self-hosted 1Password (B5 / 2SKD / SRP-4096) client and MCP secret broker"
  homepage "https://github.com/hongkongkiwi-ai-lab/1pw-mcp-unofficial"
  version "0.3.1"
  license "MIT"

  livecheck do
    url :homepage
    strategy :github_latest
  end

  head do
    url "https://github.com/hongkongkiwi-ai-lab/1pw-mcp-unofficial.git", branch: "main"
    depends_on "rust" => :build
  end

  on_macos do
    on_arm do
      url "https://github.com/hongkongkiwi-ai-lab/1pw-mcp-unofficial/releases/download/v0.3.1/1pw-mcp-v0.3.1-aarch64-apple-darwin.tar.gz"
      sha256 "0000000000000000000000000000000000000000000000000000000000000000"
    end
    on_intel do
      url "https://github.com/hongkongkiwi-ai-lab/1pw-mcp-unofficial/releases/download/v0.3.1/1pw-mcp-v0.3.1-x86_64-apple-darwin.tar.gz"
      sha256 "0000000000000000000000000000000000000000000000000000000000000000"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/hongkongkiwi-ai-lab/1pw-mcp-unofficial/releases/download/v0.3.1/1pw-mcp-v0.3.1-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "0000000000000000000000000000000000000000000000000000000000000000"
    end
    on_intel do
      url "https://github.com/hongkongkiwi-ai-lab/1pw-mcp-unofficial/releases/download/v0.3.1/1pw-mcp-v0.3.1-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "0000000000000000000000000000000000000000000000000000000000000000"
    end
  end

  def install
    if build.head?
      system "cargo", "install", *std_cargo_args
    else
      bin.install "1pw-mcp"
    end
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/1pw-mcp --version")
    assert_match "1pw-mcp", shell_output("#{bin}/1pw-mcp --help")
  end
end
