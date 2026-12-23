# Homebrew formula for Costorah's agent. The release workflow fills in the version and checksums and attaches the
# result to the draft release; copy it into your tap (a repository named homebrew-costorah) to publish it:
#   brew install muhammedimrans/costorah/costorah
class Costorah < Formula
  desc "Local guard for AI coding agents (Claude Code, Cursor, MCP servers)"
  homepage "https://github.com/muhammedimrans/Costorah_Personal"
  version "@VERSION@"
  # PolyForm Strict 1.0.0 (LICENSE in the repository) is not on the SPDX list Homebrew uses
  license :cannot_represent

  on_macos do
    on_arm do
      url "@BASE_URL@/aineb-agent-macos-aarch64"
      sha256 "@SHA_MACOS_AARCH64@"
    end
    on_intel do
      url "@BASE_URL@/aineb-agent-macos-x86_64"
      sha256 "@SHA_MACOS_X86_64@"
    end
  end
  on_linux do
    on_intel do
      url "@BASE_URL@/aineb-agent-linux-x86_64"
      sha256 "@SHA_LINUX_X86_64@"
    end
    on_arm do
      url "@BASE_URL@/aineb-agent-linux-aarch64"
      sha256 "@SHA_LINUX_AARCH64@"
    end
  end

  def install
    bin.install Dir["aineb-agent-*"].first => "aineb-agent"
    # `aineb-run CMD` is the hard lock (the same program): namespaces on Linux, Seatbelt on macOS
    bin.install_symlink "aineb-agent" => "aineb-run"
  end

  def caveats
    <<~EOS
      Next, run the guided setup. It explains each step and asks before it changes anything
      (your agents' settings, the login service, your Costorah account):
        aineb-agent setup
      Update with `brew upgrade costorah` (the built-in updater leaves Homebrew installs alone).
    EOS
  end

  test do
    assert_match "aineb-agent", shell_output("#{bin}/aineb-agent version")
  end
end
