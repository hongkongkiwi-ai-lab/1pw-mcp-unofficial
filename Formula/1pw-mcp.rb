class OnepwMcp < Formula
  desc "Unofficial self-hosted 1Password (B5 / 2SKD / SRP-4096) client and MCP secret broker"
  homepage "https://github.com/hongkongkiwi-ai-lab/1pw-mcp-unofficial"
  version "0.3.0"
  license "MIT"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/hongkongkiwi-ai-lab/1pw-mcp-unofficial/releases/download/v#{version}/1pw-mcp-aarch64-apple-darwin.tar.gz"
    else
      url "https://github.com/hongkongkiwi-ai-lab/1pw-mcp-unofficial/releases/download/v#{version}/1pw-mcp-x86_64-apple-darwin.tar.gz"
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/hongkongkiwi-ai-lab/1pw-mcp-unofficial/releases/download/v#{version}/1pw-mcp-aarch64-unknown-linux-gnu.tar.gz"
    else
      url "https://github.com/hongkongkiwi-ai-lab/1pw-mcp-unofficial/releases/download/v#{version}/1pw-mcp-x86_64-unknown-linux-gnu.tar.gz"
    end
  end

  def install
    bin.install "1pw-mcp"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/1pw-mcp --version")
  end
end
