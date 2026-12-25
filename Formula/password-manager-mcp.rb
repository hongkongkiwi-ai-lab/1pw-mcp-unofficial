class PasswordManagerMcp < Formula
  desc "Self-hosted multi-provider password manager MCP broker (1Password B5 + Bitwarden)"
  homepage "https://github.com/hongkongkiwi-ai-lab/password-manager-mcp"
  version "0.6.0"
  license "MIT"

  livecheck do
    url :homepage
    strategy :github_latest
  end

  head do
    url "https://github.com/hongkongkiwi-ai-lab/password-manager-mcp.git", branch: "main"
    depends_on "rust" => :build
  end

  # SHA-256 digests below are auto-synced by hongkongkiwi-ai-lab/homebrew-tap on every release
  # (release-published dispatch + daily auto-update); they are placeholders between releases.
  on_macos do
    on_arm do
      url "https://github.com/hongkongkiwi-ai-lab/password-manager-mcp/releases/download/v0.6.0/password-manager-mcp-v0.6.0-aarch64-apple-darwin.tar.gz"
      sha256 "0000000000000000000000000000000000000000000000000000000000000000"
    end
    on_intel do
      url "https://github.com/hongkongkiwi-ai-lab/password-manager-mcp/releases/download/v0.6.0/password-manager-mcp-v0.6.0-x86_64-apple-darwin.tar.gz"
      sha256 "0000000000000000000000000000000000000000000000000000000000000000"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/hongkongkiwi-ai-lab/password-manager-mcp/releases/download/v0.6.0/password-manager-mcp-v0.6.0-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "0000000000000000000000000000000000000000000000000000000000000000"
    end
    on_intel do
      url "https://github.com/hongkongkiwi-ai-lab/password-manager-mcp/releases/download/v0.6.0/password-manager-mcp-v0.6.0-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "0000000000000000000000000000000000000000000000000000000000000000"
    end
  end

  def install
    if build.head?
      system "cargo", "install", *std_cargo_args
    else
      bin.install "password-manager-mcp"
    end
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/password-manager-mcp --version")
    assert_match "password-manager-mcp", shell_output("#{bin}/password-manager-mcp --help")
  end
end
