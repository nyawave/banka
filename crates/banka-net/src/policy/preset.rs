use std::sync::LazyLock;

use super::rule::NamePattern;

const WEB: &[&str] = &[
    // AI providers and coding agents
    "anthropic.com",
    "*.anthropic.com",
    "claude.ai",
    "*.claude.ai",
    "claude.com",
    "*.claude.com",
    "*.claudeusercontent.com",
    "openai.com",
    "*.openai.com",
    "chatgpt.com",
    "*.chatgpt.com",
    "*.oaiusercontent.com",
    "generativelanguage.googleapis.com",
    "aiplatform.googleapis.com",
    "*-aiplatform.googleapis.com",
    "aiplatform.*.rep.googleapis.com",
    "antigravity.google",
    "cloudcode-pa.googleapis.com",
    "daily-cloudcode-pa.googleapis.com",
    "aicode.googleapis.com",
    "businessaicode.googleapis.com",
    "businessaicode.*.rep.googleapis.com",
    "discoveryengine.googleapis.com",
    "cloudresourcemanager.googleapis.com",
    "oauth2.googleapis.com",
    "www.googleapis.com",
    "accounts.google.com",
    "ai.google.dev",
    "bedrock.*.amazonaws.com",
    "bedrock-runtime.*.amazonaws.com",
    "bedrock-mantle.*.api.aws",
    "sts.amazonaws.com",
    "sts.*.amazonaws.com",
    "*.openai.azure.com",
    "*.services.ai.azure.com",
    "api.mistral.ai",
    "codestral.mistral.ai",
    "api.groq.com",
    "api.deepseek.com",
    "api.x.ai",
    "api.cohere.com",
    "api.cohere.ai",
    "api.together.xyz",
    "api.together.ai",
    "api.fireworks.ai",
    "*.api.fireworks.ai",
    "api.deepinfra.com",
    "api.novita.ai",
    "api.sambanova.ai",
    "api.siliconflow.com",
    "api.siliconflow.cn",
    "api.hyperbolic.xyz",
    "api.featherless.ai",
    "api.friendli.ai",
    "api.inference.net",
    "api.inference.wandb.ai",
    "api.modular.com",
    "api.synthetic.new",
    "api.tokenfactory.nebius.com",
    "api.scaleway.ai",
    "api.vultrinference.com",
    "inference.baseten.co",
    "inference.do-ai.run",
    "inference.hetzner.com",
    "inference.tinfoil.sh",
    "llm.chutes.ai",
    "oai.endpoints.kepler.ai.cloud.ovh.net",
    "inference.generativeai.*.oci.oraclecloud.com",
    "integrate.api.nvidia.com",
    "ai.api.nvidia.com",
    "api.cerebras.ai",
    "api.perplexity.ai",
    "api.venice.ai",
    "api.meta.ai",
    "api.nova.amazon.com",
    "api.upstage.ai",
    "api.ai21.com",
    "api.arcee.ai",
    "api.inceptionlabs.ai",
    "api.morphllm.com",
    "inference.poolside.ai",
    "api.voyageai.com",
    "api.jina.ai",
    "api.elevenlabs.io",
    "api.deepgram.com",
    "api.assemblyai.com",
    "api.replicate.com",
    "api.moonshot.ai",
    "api.moonshot.cn",
    "api.kimi.com",
    "api.kimi.ai",
    "api.z.ai",
    "open.bigmodel.cn",
    "api.minimax.io",
    "api.minimax.cn",
    "api.minimaxi.com",
    "dashscope.aliyuncs.com",
    "dashscope-intl.aliyuncs.com",
    "coding.dashscope.aliyuncs.com",
    "coding-intl.dashscope.aliyuncs.com",
    "token-plan.maas.qwencloudapi.com",
    "token-plan.maas.qianwenaiapi.com",
    "chat.qwen.ai",
    "portal.qwen.ai",
    "api-inference.modelscope.cn",
    "ark.cn-beijing.volces.com",
    "ark.ap-southeast.bytepluses.com",
    "api.stepfun.com",
    "api.stepfun.ai",
    "*.xiaomimimo.com",
    "api.lkeap.cloud.tencent.com",
    "tokenhub.tencentmaas.com",
    "tokenhub-intl.tencentcloudmaas.com",
    "api.longcat.chat",
    "openrouter.ai",
    "*.openrouter.ai",
    "models.github.ai",
    "ai-gateway.vercel.sh",
    "gateway.ai.cloudflare.com",
    "ai-gateway.helicone.ai",
    "api.portkey.ai",
    "router.requesty.ai",
    "api.llmgateway.io",
    "api.kilo.ai",
    "api.cline.bot",
    "api.poe.com",
    "zenmux.ai",
    "nano-gpt.com",
    "aihubmix.com",
    "hyper.charm.land",
    "opencode.ai",
    "*.opencode.ai",
    "models.dev",
    "ampcode.com",
    "*.ampcode.com",
    "cursor.com",
    "*.cursor.com",
    "*.cursor.sh",
    "huggingface.co",
    "*.huggingface.co",
    "hf.co",
    "*.hf.co",
    "ollama.com",
    "registry.ollama.ai",
    // Git forges
    "github.com",
    "*.github.com",
    "*.githubusercontent.com",
    "github.githubassets.com",
    "*.githubcopilot.com",
    "default.exp-tas.com",
    "ghcr.io",
    "*.pkg.github.com",
    "gitlab.com",
    "*.gitlab.com",
    "*.gitlab-static.net",
    "bitbucket.org",
    "*.bitbucket.org",
    "codeberg.org",
    "*.codeberg.org",
    "sr.ht",
    "*.sr.ht",
    "gitea.com",
    "*.googlesource.com",
    "git.kernel.org",
    "git.savannah.gnu.org",
    "salsa.debian.org",
    "gitlab.freedesktop.org",
    "gitlab.gnome.org",
    "invent.kde.org",
    // JavaScript
    "registry.npmjs.org",
    "npmjs.com",
    "*.npmjs.com",
    "registry.yarnpkg.com",
    "yarnpkg.com",
    "*.yarnpkg.com",
    "jsr.io",
    "npm.jsr.io",
    "nodejs.org",
    "*.nodejs.org",
    "deb.nodesource.com",
    "rpm.nodesource.com",
    "get.volta.sh",
    "fnm.vercel.app",
    "deno.land",
    "*.deno.land",
    "deno.com",
    "*.deno.com",
    "bun.sh",
    "bun.com",
    "pnpm.io",
    "get.pnpm.io",
    "unpkg.com",
    "cdn.jsdelivr.net",
    "data.jsdelivr.com",
    "esm.sh",
    "cdnjs.cloudflare.com",
    "cdn.playwright.dev",
    "playwright.download.prss.microsoft.com",
    "playwright.azureedge.net",
    "storage.googleapis.com",
    "googlechromelabs.github.io",
    "fonts.googleapis.com",
    "fonts.gstatic.com",
    "electronjs.org",
    "*.electronjs.org",
    "download.cypress.io",
    "cdn.cypress.io",
    "binaries.prisma.sh",
    // Python
    "pypi.org",
    "*.pypi.org",
    "files.pythonhosted.org",
    "bootstrap.pypa.io",
    "python.org",
    "*.python.org",
    "astral.sh",
    "*.astral.sh",
    "repo.anaconda.com",
    "conda.anaconda.org",
    "*.anaconda.org",
    "prefix.dev",
    "*.prefix.dev",
    "micro.mamba.pm",
    "download.pytorch.org",
    "install.python-poetry.org",
    // Rust
    "crates.io",
    "*.crates.io",
    "docs.rs",
    "rust-lang.org",
    "*.rust-lang.org",
    "rustup.rs",
    "sh.rustup.rs",
    "cargo.binstall.dev",
    // Go
    "go.dev",
    "*.go.dev",
    "golang.org",
    "*.golang.org",
    "gopkg.in",
    "google.golang.org",
    // JVM
    "repo.maven.apache.org",
    "repo1.maven.org",
    "central.sonatype.com",
    "oss.sonatype.org",
    "s01.oss.sonatype.org",
    "gradle.org",
    "*.gradle.org",
    "maven.google.com",
    "dl.google.com",
    "dl-ssl.google.com",
    "jitpack.io",
    "repo.spring.io",
    "packages.confluent.io",
    "api.adoptium.net",
    "packages.adoptium.net",
    "download.oracle.com",
    "api.sdkman.io",
    "get.sdkman.io",
    "kotlinlang.org",
    "download.jetbrains.com",
    "download-cdn.jetbrains.com",
    "repo.scala-sbt.org",
    "repo.typesafe.com",
    // Ruby, PHP, .NET, Perl, R, Julia, Haskell, Elixir, OCaml, Swift, Dart, Lua, Zig
    "rubygems.org",
    "*.rubygems.org",
    "ruby-lang.org",
    "*.ruby-lang.org",
    "packagist.org",
    "*.packagist.org",
    "getcomposer.org",
    "php.net",
    "*.php.net",
    "nuget.org",
    "*.nuget.org",
    "dot.net",
    "dotnet.microsoft.com",
    "builds.dotnet.microsoft.com",
    "packages.microsoft.com",
    "aka.ms",
    "download.visualstudio.microsoft.com",
    "cpan.org",
    "*.cpan.org",
    "metacpan.org",
    "*.metacpan.org",
    "cran.r-project.org",
    "cloud.r-project.org",
    "packagemanager.posit.co",
    "julialang.org",
    "*.julialang.org",
    "hackage.haskell.org",
    "downloads.haskell.org",
    "get-ghcup.haskell.org",
    "www.stackage.org",
    "hex.pm",
    "*.hex.pm",
    "opam.ocaml.org",
    "swift.org",
    "*.swift.org",
    "pub.dev",
    "*.pub.dev",
    "dart.dev",
    "flutter.dev",
    "luarocks.org",
    "ziglang.org",
    "*.ziglang.org",
    "cdn.cocoapods.org",
    // Container images
    "docker.io",
    "*.docker.io",
    "docker.com",
    "*.docker.com",
    "production.cloudflare.docker.com",
    "quay.io",
    "*.quay.io",
    "gcr.io",
    "*.gcr.io",
    "*.pkg.dev",
    "registry.k8s.io",
    "*.registry.k8s.io",
    "mcr.microsoft.com",
    "*.data.mcr.microsoft.com",
    "public.ecr.aws",
    "registry.gitlab.com",
    // Linux distributions
    "debian.org",
    "*.debian.org",
    "ubuntu.com",
    "*.ubuntu.com",
    "*.launchpad.net",
    "launchpad.net",
    "ppa.launchpadcontent.net",
    "dl-cdn.alpinelinux.org",
    "*.alpinelinux.org",
    "fedoraproject.org",
    "*.fedoraproject.org",
    "*.centos.org",
    "*.rockylinux.org",
    "*.almalinux.org",
    "archlinux.org",
    "*.archlinux.org",
    "geo.mirror.pkgbuild.com",
    "*.opensuse.org",
    "*.voidlinux.org",
    "*.gentoo.org",
    "nixos.org",
    "*.nixos.org",
    "install.determinate.systems",
    "brew.sh",
    "formulae.brew.sh",
    // Tool vendors
    "kernel.org",
    "*.kernel.org",
    "gnu.org",
    "*.gnu.org",
    "sourceforge.net",
    "*.sourceforge.net",
    "apache.org",
    "*.apache.org",
    "llvm.org",
    "*.llvm.org",
    "cmake.org",
    "releases.hashicorp.com",
    "registry.terraform.io",
    "apt.releases.hashicorp.com",
    "rpm.releases.hashicorp.com",
    "registry.opentofu.org",
    "get.opentofu.org",
    "awscli.amazonaws.com",
    "sdk.cloud.google.com",
    "packages.cloud.google.com",
    "dl.k8s.io",
    "pkgs.k8s.io",
    "prod-cdn.packages.k8s.io",
    "get.helm.sh",
    "cli.github.com",
    "apt.postgresql.org",
    "download.postgresql.org",
    "fastdl.mongodb.org",
    "repo.mongodb.org",
    "cdn.mysql.com",
    "repo.mysql.com",
    "packages.redis.io",
    "artifacts.elastic.co",
    "nginx.org",
    "packages.sury.org",
    "sqlite.org",
    "www.sqlite.org",
    "openssl.org",
    "www.openssl.org",
    "curl.se",
    "mise.run",
    "mise.jdx.dev",
    "mise-versions.jdx.dev",
    // Documentation
    "developer.mozilla.org",
    "stackoverflow.com",
    "*.stackexchange.com",
    "readthedocs.io",
    "*.readthedocs.io",
    "*.readthedocs.org",
    "devdocs.io",
    "learn.microsoft.com",
    "*.wikipedia.org",
    "man7.org",
    "react.dev",
    "nextjs.org",
    "vuejs.org",
    "nuxt.com",
    "svelte.dev",
    "angular.dev",
    "astro.build",
    "vite.dev",
    "vitest.dev",
    "webpack.js.org",
    "rollupjs.org",
    "esbuild.github.io",
    "tailwindcss.com",
    "ui.shadcn.com",
    "www.typescriptlang.org",
    "eslint.org",
    "prettier.io",
    "jestjs.io",
    "playwright.dev",
    "docs.cypress.io",
    "storybook.js.org",
    "expressjs.com",
    "docs.nestjs.com",
    "fastify.dev",
    "hono.dev",
    "orm.drizzle.team",
    "www.prisma.io",
    "tanstack.com",
    "redux.js.org",
    "reactrouter.com",
    "reactnative.dev",
    "docs.expo.dev",
    "graphql.org",
    "zod.dev",
    "socket.io",
    "threejs.org",
    "d3js.org",
    "fastapi.tiangolo.com",
    "docs.djangoproject.com",
    "www.djangoproject.com",
    "flask.palletsprojects.com",
    "pydantic.dev",
    "docs.pydantic.dev",
    "docs.sqlalchemy.org",
    "numpy.org",
    "pandas.pydata.org",
    "scikit-learn.org",
    "pytorch.org",
    "docs.pytorch.org",
    "www.tensorflow.org",
    "docs.pytest.org",
    "tokio.rs",
    "serde.rs",
    "spring.io",
    "docs.spring.io",
    "junit.org",
    "laravel.com",
    "symfony.com",
    "rubyonrails.org",
    "guides.rubyonrails.org",
    "kubernetes.io",
    "helm.sh",
    "developer.hashicorp.com",
    "docs.ansible.com",
    "www.postgresql.org",
    "redis.io",
    "www.mongodb.com",
    "dev.mysql.com",
    "git-scm.com",
    "developers.google.com",
    "cloud.google.com",
    "developer.android.com",
    "developer.apple.com",
    "docs.aws.amazon.com",
    "developers.cloudflare.com",
    "vercel.com",
    "docs.netlify.com",
    "web.dev",
    "caniuse.com",
    "www.w3.org",
    "html.spec.whatwg.org",
    "fetch.spec.whatwg.org",
    "www.rfc-editor.org",
    "datatracker.ietf.org",
    "semver.org",
    "spec.openapis.org",
    "www.freedesktop.org",
    "cppreference.com",
    "en.cppreference.com",
    "modelcontextprotocol.io",
    "context7.com",
    "mcp.context7.com",
    "geminicli.com",
    "schemastore.org",
    "*.schemastore.org",
    "json-schema.org",
    "example.com",
    "www.example.com",
];

const GIT: &[&str] = &[
    "github.com",
    "ssh.github.com",
    "gitlab.com",
    "altssh.gitlab.com",
    "bitbucket.org",
    "altssh.bitbucket.org",
    "codeberg.org",
    "git.sr.ht",
    "gitea.com",
    "ssh.dev.azure.com",
    "vs-ssh.visualstudio.com",
];

const WEB_PORTS: &[u16] = &[80, 443];
const GIT_PORTS: &[u16] = &[22, 9418];

struct Compiled {
    web: Vec<NamePattern>,
    git: Vec<NamePattern>,
}

fn compile(list: &[&str]) -> Vec<NamePattern> {
    list.iter().filter_map(|s| s.parse().ok()).collect()
}

static COMPILED: LazyLock<Compiled> = LazyLock::new(|| Compiled { web: compile(WEB), git: compile(GIT) });

pub(super) fn balanced_allows(name: &str, port: Option<u16>) -> bool {
    let hit = |list: &[NamePattern], ports: &[u16]| {
        port.is_none_or(|p| ports.contains(&p)) && list.iter().any(|n| n.matches(name))
    };
    hit(&COMPILED.web, WEB_PORTS) || hit(&COMPILED.git, GIT_PORTS)
}

pub fn balanced_rules() -> impl Iterator<Item = (&'static str, &'static [u16])> {
    WEB.iter().map(|n| (*n, WEB_PORTS)).chain(GIT.iter().map(|n| (*n, GIT_PORTS)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn list_is_well_formed() {
        for (n, _) in balanced_rules() {
            assert!(n.parse::<NamePattern>().is_ok(), "{n}");
        }
        let mut seen = std::collections::HashSet::new();
        for n in WEB {
            assert!(seen.insert(n), "duplicate {n}");
        }
    }

    #[test]
    fn everyday_work_is_possible() {
        let hosts = "
            claude.ai downloads.claude.ai api.anthropic.com platform.claude.com mcp-proxy.anthropic.com
            chatgpt.com auth.openai.com api.openai.com api.githubcopilot.com cloudcode-pa.googleapis.com
            antigravity.google daily-cloudcode-pa.googleapis.com businessaicode.eu.rep.googleapis.com
            opencode.ai models.dev openrouter.ai
            github.com api.github.com codeload.github.com raw.githubusercontent.com
            release-assets.githubusercontent.com objects.githubusercontent.com gitlab.com
            registry.npmjs.org registry.yarnpkg.com repo.yarnpkg.com nodejs.org deb.nodesource.com
            fonts.googleapis.com fonts.gstatic.com cdn.cypress.io cdn.playwright.dev binaries.prisma.sh
            pypi.org files.pythonhosted.org astral.sh download.pytorch.org conda.anaconda.org
            index.crates.io static.crates.io static.rust-lang.org proxy.golang.org sum.golang.org
            repo.maven.apache.org services.gradle.org plugins.gradle.org dl.google.com
            rubygems.org repo.packagist.org api.nuget.org pub.dev repo.hex.pm
            registry-1.docker.io auth.docker.io production.cloudflare.docker.com
            production.cloudfront.docker.com pkg-containers.githubusercontent.com cdn01.quay.io
            eastus.data.mcr.microsoft.com deb.debian.org security.debian.org archive.ubuntu.com
            dl-cdn.alpinelinux.org fastdl.mongodb.org huggingface.co cdn-lfs.hf.co
            react.dev docs.python.org developer.mozilla.org docs.djangoproject.com ru.wikipedia.org";
        for h in hosts.split_whitespace() {
            assert!(balanced_allows(h, Some(443)), "{h}");
        }
        for h in ["deb.debian.org", "security.ubuntu.com"] {
            assert!(balanced_allows(h, Some(80)), "{h}");
        }
    }

    #[test]
    fn providers_of_models_are_reachable() {
        let hosts = "
            api.anthropic.com api.openai.com chatgpt.com generativelanguage.googleapis.com
            us-central1-aiplatform.googleapis.com aiplatform.eu.rep.googleapis.com cloudcode-pa.googleapis.com
            bedrock-runtime.us-east-1.amazonaws.com me.openai.azure.com me.services.ai.azure.com
            api.githubcopilot.com api.individual.githubcopilot.com models.github.ai
            api.mistral.ai codestral.mistral.ai api.x.ai api.deepseek.com api.groq.com api.cerebras.ai
            api.together.xyz api.fireworks.ai api.deepinfra.com api.cohere.com api.perplexity.ai
            api.moonshot.ai api.kimi.com api.z.ai open.bigmodel.cn api.minimax.io
            dashscope-intl.aliyuncs.com coding-intl.dashscope.aliyuncs.com ark.cn-beijing.volces.com
            integrate.api.nvidia.com router.huggingface.co ollama.com openrouter.ai opencode.ai
            ai-gateway.vercel.sh gateway.ai.cloudflare.com api.siliconflow.com token-plan-sgp.xiaomimimo.com";
        for h in hosts.split_whitespace() {
            assert!(balanced_allows(h, Some(443)), "{h}");
        }
    }

    #[test]
    fn places_to_leak_to_are_closed() {
        let hosts = "
            pastebin.com webhook.site transfer.sh api.telegram.org discord.com hooks.slack.com
            evil.s3.amazonaws.com s3.amazonaws.com evil.s3.eu-west-1.amazonaws.com
            evil.r2.cloudflarestorage.com evil.blob.core.windows.net evil.azureedge.net
            evil.cloudfront.net evil.vercel.app evil.netlify.app evil.pages.dev evil.workers.dev
            evil.github.io evil.gitlab.io evil.deno.dev evil.hf.space evil.ngrok.io evil.web.app
            evil.herokuapp.com evil.lambda-url.us-east-1.on.aws evil.execute-api.us-east-1.amazonaws.com
            bedrock.evil.com.amazonaws.com evilgithub.com github.com.evil.com notdebian.org";
        for h in hosts.split_whitespace() {
            assert!(!balanced_allows(h, None), "{h}");
        }
    }

    #[test]
    fn ports() {
        assert!(balanced_allows("github.com", Some(22)));
        assert!(balanced_allows("github.com", Some(443)));
        assert!(!balanced_allows("github.com", Some(25)));
        assert!(!balanced_allows("pypi.org", Some(22)));
        assert!(balanced_allows("bedrock-runtime.eu-west-1.amazonaws.com", Some(443)));
        assert!(!balanced_allows("evil.com", None));
    }
}
