from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum

from safesweep.models import ActionKind, PlatformKind, Recommendation

MACOS_PROTECTED_TEMP_NAMES = (
    "com.apple.bird",
    "com.apple.cloudd",
    "com.apple.clouddocs",
    "com.apple.fileproviderd",
    "com.apple.mail",
    "com.apple.nsurlsessiond",
)


class RuleMode(StrEnum):
    WHOLE = "whole"
    STALE_CHILDREN = "stale-children"


@dataclass(frozen=True, slots=True)
class RulePath:
    root: str
    pattern: str


@dataclass(frozen=True, slots=True)
class RuleSpec:
    id: str
    title: str
    category: str
    recommendation: Recommendation
    action: ActionKind
    reason: str
    impact: str
    paths: tuple[RulePath, ...]
    platforms: tuple[PlatformKind, ...] = (PlatformKind.MACOS, PlatformKind.WINDOWS)
    processes: tuple[str, ...] = ()
    interpreter_markers: tuple[str, ...] = ()
    # A generic interpreter running any script blocks the rule, not only marker matches.
    match_any_script: bool = False
    mode: RuleMode = RuleMode.WHOLE
    age_setting: str = ""
    advice: str = ""
    excluded_child_names: tuple[str, ...] = ()
    verify_no_open_files: bool = False


COMMON_RULES: tuple[RuleSpec, ...] = (
    RuleSpec(
        id="node-package-cache",
        title="Node.js package caches",
        category="Developer",
        recommendation=Recommendation.RECOMMENDED,
        action=ActionKind.TRASH,
        reason="npm and npx downloads are reproducible from package registries.",
        impact="The next npm/npx install downloads packages again.",
        paths=(
            RulePath("home", ".npm/_cacache"),
            RulePath("home", ".npm/_npx"),
            RulePath("home", ".npm/_logs"),
            RulePath("local_data", "npm-cache/_cacache"),
            RulePath("local_data", "npm-cache/_npx"),
            RulePath("local_data", "npm-cache/_logs"),
        ),
        processes=("node", "node.exe", "npm", "npm.exe", "npx", "npx.exe"),
        interpreter_markers=("npm-cli.js", "npx-cli.js", "npm", "npx"),
    ),
    RuleSpec(
        id="js-build-caches",
        title="JavaScript build-tool caches",
        category="Developer",
        recommendation=Recommendation.RECOMMENDED,
        action=ActionKind.TRASH,
        reason="Vite, webpack, Turbo, ESLint, and related indexes are generated build data.",
        impact="The next build or editor run rebuilds indexes and may be slower once.",
        paths=(
            RulePath("home", ".turbo/cache"),
            RulePath("home", ".cache/vite"),
            RulePath("home", ".cache/webpack"),
            RulePath("home", ".cache/eslint"),
            RulePath("home", ".cache/prettier"),
            RulePath("home", ".parcel-cache"),
        ),
        processes=("node", "node.exe"),
        interpreter_markers=("vite", "webpack", "turbo", "eslint", "prettier", "parcel"),
    ),
    RuleSpec(
        id="pnpm-store",
        title="pnpm package store",
        category="Developer",
        recommendation=Recommendation.REVIEW,
        action=ActionKind.TRASH,
        reason="The content-addressed pnpm store can be rebuilt from registries.",
        impact=(
            "Projects may need downloads again. APFS clone blocks may remain shared with installs, "
            "so space freed after emptying Trash may be much smaller than estimated."
        ),
        paths=(
            RulePath("home", "Library/pnpm/store"),
            RulePath("home", ".local/share/pnpm/store"),
            RulePath("home", ".pnpm-store"),
            RulePath("local_data", "pnpm/store"),
        ),
        processes=("pnpm", "pnpm.exe", "node", "node.exe"),
        interpreter_markers=("pnpm",),
    ),
    RuleSpec(
        id="yarn-cache",
        title="Yarn package cache",
        category="Developer",
        recommendation=Recommendation.REVIEW,
        action=ActionKind.TRASH,
        reason="Global Yarn downloads can be fetched again.",
        impact="Offline installs stop working until packages are downloaded again.",
        paths=(
            RulePath("home", ".cache/yarn"),
            RulePath("home", ".yarn/cache"),
            RulePath("cache", "Yarn"),
            RulePath("local_data", "Yarn/Cache"),
        ),
        processes=("yarn", "yarn.exe", "node", "node.exe"),
        interpreter_markers=("yarn",),
    ),
    RuleSpec(
        id="python-tool-caches",
        title="Python package and analysis caches",
        category="Developer",
        recommendation=Recommendation.RECOMMENDED,
        action=ActionKind.TRASH,
        reason="pip, uv, Poetry, Ruff, and mypy caches are downloaded or generated data.",
        impact=(
            "Dependencies may download again. On APFS, uv cache clone blocks may remain shared "
            "with installs, so space freed after emptying Trash may be much smaller than estimated."
        ),
        paths=(
            RulePath("home", ".cache/pip"),
            RulePath("home", ".cache/uv"),
            RulePath("home", ".cache/pypoetry"),
            RulePath("home", ".cache/ruff"),
            RulePath("home", ".cache/mypy"),
            RulePath("cache", "pip"),
            RulePath("cache", "uv"),
            RulePath("cache", "pypoetry"),
            RulePath("local_data", "pip/Cache"),
            RulePath("local_data", "uv/cache"),
            RulePath("local_data", "pypoetry/Cache"),
        ),
        processes=("python", "python3", "python.exe", "uv", "uv.exe"),
        interpreter_markers=("pip", "uv", "poetry", "ruff", "mypy"),
    ),
    RuleSpec(
        id="go-build-cache",
        title="Go build and analysis caches",
        category="Developer",
        recommendation=Recommendation.RECOMMENDED,
        action=ActionKind.TRASH,
        reason="Compiled Go objects and language-server indexes are generated.",
        impact="The next build and gopls analysis perform full recompilation/re-indexing.",
        paths=(
            RulePath("cache", "go-build"),
            RulePath("cache", "gopls"),
            RulePath("local_data", "go-build"),
        ),
        processes=("go", "go.exe", "gopls", "gopls.exe"),
    ),
    RuleSpec(
        id="go-module-cache",
        title="Go module download cache",
        category="Developer",
        recommendation=Recommendation.REVIEW,
        action=ActionKind.TRASH,
        reason="Downloaded modules can be restored by the Go proxy or source repositories.",
        impact=(
            "Large dependencies download again; private or unavailable versions may not restore."
        ),
        paths=(RulePath("home", "go/pkg/mod"),),
        processes=("go", "go.exe", "gopls", "gopls.exe"),
    ),
    RuleSpec(
        id="gradle-cache",
        title="Gradle dependency and build caches",
        category="Developer",
        recommendation=Recommendation.REVIEW,
        action=ActionKind.TRASH,
        reason=(
            "Gradle dependencies and build outputs are reproducible when "
            "repositories remain available."
        ),
        impact="The next Android/JVM build can require a large download and full rebuild.",
        paths=(
            RulePath("home", ".gradle/caches"),
            RulePath("home", ".gradle/wrapper/dists"),
            RulePath("home", ".gradle/daemon"),
        ),
        processes=("java", "java.exe", "gradle", "gradle.exe"),
        interpreter_markers=("gradle",),
    ),
    RuleSpec(
        id="maven-cache",
        title="Maven local repository",
        category="Developer",
        recommendation=Recommendation.REVIEW,
        action=ActionKind.TRASH,
        reason="Most Maven artifacts can be downloaded again.",
        impact="Offline builds break and removed/private artifacts may be impossible to restore.",
        paths=(RulePath("home", ".m2/repository"),),
        processes=("java", "java.exe", "mvn", "mvn.exe"),
        interpreter_markers=("maven", "plexus-classworlds"),
    ),
    RuleSpec(
        id="cargo-cache",
        title="Rust Cargo registry and Git caches",
        category="Developer",
        recommendation=Recommendation.REVIEW,
        action=ActionKind.TRASH,
        reason="Registry sources, indexes, and Git checkouts are downloaded build inputs.",
        impact="Cargo downloads crates and Git dependencies again; offline builds stop working.",
        paths=(
            RulePath("home", ".cargo/registry/cache"),
            RulePath("home", ".cargo/registry/src"),
            RulePath("home", ".cargo/registry/index"),
            RulePath("home", ".cargo/git"),
        ),
        processes=("cargo", "cargo.exe", "rustc", "rustc.exe", "rust-analyzer"),
    ),
    RuleSpec(
        id="playwright-browsers",
        title="Playwright browser downloads",
        category="Developer",
        recommendation=Recommendation.REVIEW,
        action=ActionKind.TRASH,
        reason="Playwright can reinstall its bundled browsers.",
        impact="Tests fail until the required browser versions are downloaded again.",
        paths=(
            RulePath("home", ".cache/ms-playwright"),
            RulePath("cache", "ms-playwright"),
            RulePath("local_data", "ms-playwright"),
        ),
        processes=("node", "node.exe", "playwright", "playwright.exe"),
        interpreter_markers=("playwright",),
    ),
    RuleSpec(
        id="ml-model-caches",
        title="ML model and training caches",
        category="Developer",
        recommendation=Recommendation.REVIEW,
        action=ActionKind.TRASH,
        reason="Hugging Face, PyTorch, and model-hub files are usually downloadable.",
        impact=(
            "Models can be tens of GB and may no longer be available; verify project requirements."
        ),
        paths=(
            RulePath("home", ".cache/huggingface"),
            RulePath("home", ".cache/torch"),
            RulePath("home", ".cache/tensorflow"),
            RulePath("home", ".keras/models"),
        ),
        processes=("python", "python3", "python.exe"),
        interpreter_markers=("huggingface", "transformers", "torch", "tensorflow", "keras"),
        match_any_script=True,
    ),
)


MACOS_RULES: tuple[RuleSpec, ...] = (
    RuleSpec(
        id="xcode-derived-data",
        title="Xcode DerivedData and indexes",
        category="Apple Developer",
        recommendation=Recommendation.RECOMMENDED,
        action=ActionKind.TRASH,
        reason="Build products, module caches, and indexes are generated by Xcode.",
        impact="The next Xcode build and indexing pass take longer.",
        paths=(
            RulePath("home", "Library/Developer/Xcode/DerivedData"),
            RulePath("cache", "com.apple.dt.Xcode"),
            RulePath("home", "Library/Developer/Xcode/DocumentationCache"),
        ),
        platforms=(PlatformKind.MACOS,),
        processes=("Xcode", "SourceKitService", "xcodebuild"),
    ),
    RuleSpec(
        id="xcode-device-support",
        title="Xcode device-support symbols",
        category="Apple Developer",
        recommendation=Recommendation.REVIEW,
        action=ActionKind.TRASH,
        reason="Old device-support symbols can be regenerated when the matching device reconnects.",
        impact="Debugging older devices may require another download/extraction.",
        paths=(
            RulePath("home", "Library/Developer/Xcode/iOS DeviceSupport"),
            RulePath("home", "Library/Developer/Xcode/watchOS DeviceSupport"),
            RulePath("home", "Library/Developer/Xcode/tvOS DeviceSupport"),
        ),
        platforms=(PlatformKind.MACOS,),
        processes=("Xcode", "xcodebuild"),
    ),
    RuleSpec(
        id="xcode-archives",
        title="Xcode release archives",
        category="Apple Developer",
        recommendation=Recommendation.KEEP,
        action=ActionKind.ADVICE,
        reason="Archives contain dSYMs needed to symbolicate crashes from released builds.",
        impact="Deleting an archive can make production crash reports impossible to symbolicate.",
        paths=(RulePath("home", "Library/Developer/Xcode/Archives"),),
        platforms=(PlatformKind.MACOS,),
        advice="Review releases in Xcode Organizer; SafeSweep never removes archives.",
    ),
    RuleSpec(
        id="homebrew-cache",
        title="Homebrew download cache",
        category="Package Manager",
        recommendation=Recommendation.RECOMMENDED,
        action=ActionKind.TRASH,
        reason="Downloaded bottles and source archives can be fetched again.",
        impact="A later brew install may download packages again.",
        paths=(RulePath("cache", "Homebrew"),),
        platforms=(PlatformKind.MACOS,),
        processes=("brew",),
    ),
    RuleSpec(
        id="cocoapods-cache",
        title="CocoaPods download cache",
        category="Apple Developer",
        recommendation=Recommendation.REVIEW,
        action=ActionKind.TRASH,
        reason="Pod downloads and specs can usually be fetched again.",
        impact="pod install may need the network; old/private specs may not restore.",
        paths=(
            RulePath("cache", "CocoaPods"),
            RulePath("home", ".cocoapods/repos/master"),
        ),
        platforms=(PlatformKind.MACOS,),
        processes=("pod", "Xcode"),
    ),
    RuleSpec(
        id="mac-browser-caches",
        title="Browser HTTP and code caches",
        category="Applications",
        recommendation=Recommendation.RECOMMENDED,
        action=ActionKind.TRASH,
        reason=(
            "HTTP, code, and GPU caches are regenerated; profiles, cookies, "
            "and bookmarks are excluded."
        ),
        impact="First page loads are slower. Quit browsers before cleanup.",
        paths=(
            RulePath("cache", "Google/Chrome"),
            RulePath("cache", "BraveSoftware/Brave-Browser"),
            RulePath("cache", "Microsoft Edge"),
            RulePath("cache", "Firefox/Profiles/*"),
            RulePath("local_data", "Google/Chrome/*/Cache"),
            RulePath("local_data", "Google/Chrome/*/Code Cache"),
            RulePath("local_data", "BraveSoftware/Brave-Browser/*/Cache"),
            RulePath("local_data", "BraveSoftware/Brave-Browser/*/Code Cache"),
        ),
        platforms=(PlatformKind.MACOS,),
        processes=(
            "Google Chrome",
            "Google Chrome Helper",
            "Brave Browser",
            "Brave Browser Helper",
            "Microsoft Edge",
            "Microsoft Edge Helper",
            "firefox",
        ),
    ),
    RuleSpec(
        id="mac-electron-caches",
        title="VS Code, Slack, Discord, and Teams caches",
        category="Applications",
        recommendation=Recommendation.RECOMMENDED,
        action=ActionKind.TRASH,
        reason="Only named Cache, Code Cache, GPUCache, and CachedData directories are included.",
        impact="Quit affected apps; they rebuild caches on next launch.",
        paths=(
            RulePath("local_data", "Code/Cache"),
            RulePath("local_data", "Code/CachedData"),
            RulePath("local_data", "Code/Code Cache"),
            RulePath("local_data", "Slack/Cache"),
            RulePath("local_data", "Slack/Code Cache"),
            RulePath("local_data", "discord/Cache"),
            RulePath("local_data", "discord/Code Cache"),
            RulePath("local_data", "Microsoft/Teams/Cache"),
        ),
        platforms=(PlatformKind.MACOS,),
        processes=(
            "Code",
            "Code Helper",
            "Slack",
            "Slack Helper",
            "Discord",
            "Discord Helper",
            "Microsoft Teams",
            "Microsoft Teams Helper",
        ),
    ),
    RuleSpec(
        id="mac-stale-logs",
        title="Stale user application logs",
        category="Temporary",
        recommendation=Recommendation.REVIEW,
        action=ActionKind.TRASH,
        reason="Only top-level log groups with no changes during the configured age are offered.",
        impact="Historical diagnostics disappear after Trash is emptied.",
        paths=(RulePath("home", "Library/Logs"),),
        platforms=(PlatformKind.MACOS,),
        mode=RuleMode.STALE_CHILDREN,
        age_setting="stale_log_days",
        verify_no_open_files=True,
    ),
    RuleSpec(
        id="mac-stale-temp",
        title="Stale per-user temporary items",
        category="Temporary",
        recommendation=Recommendation.REVIEW,
        action=ActionKind.TRASH,
        reason=(
            "Only immediate temp children whose entire tree is older than "
            "the configured age are offered."
        ),
        impact=(
            "A paused application could still expect old temporary state; inspect details first."
        ),
        paths=(RulePath("temp", ""),),
        platforms=(PlatformKind.MACOS,),
        mode=RuleMode.STALE_CHILDREN,
        age_setting="stale_temp_days",
        excluded_child_names=MACOS_PROTECTED_TEMP_NAMES,
        verify_no_open_files=True,
    ),
    RuleSpec(
        id="mac-docker-data",
        title="Docker Desktop disk image",
        category="Containers",
        recommendation=Recommendation.ADVICE,
        action=ActionKind.ADVICE,
        reason="Docker disk images contain images, containers, build cache, and possibly volumes.",
        impact="Direct deletion destroys Docker state.",
        paths=(
            RulePath("home", "Library/Containers/com.docker.docker/Data/vms/0/data/Docker.raw"),
        ),
        platforms=(PlatformKind.MACOS,),
        advice=(
            "Use `docker system df -v`, then prune only reviewed objects. "
            "Named volumes need a separate decision."
        ),
    ),
)


WINDOWS_RULES: tuple[RuleSpec, ...] = (
    RuleSpec(
        id="windows-stale-temp",
        title="Stale per-user temporary items",
        category="Temporary",
        recommendation=Recommendation.REVIEW,
        action=ActionKind.TRASH,
        reason=(
            "Only immediate %TEMP% children whose complete tree is older than "
            "the threshold are offered."
        ),
        impact=(
            "Locked files are skipped; a paused application may still expect old temporary state."
        ),
        paths=(RulePath("temp", ""),),
        platforms=(PlatformKind.WINDOWS,),
        mode=RuleMode.STALE_CHILDREN,
        age_setting="stale_temp_days",
    ),
    RuleSpec(
        id="windows-error-reports",
        title="Old crash dumps and user error reports",
        category="Temporary",
        recommendation=Recommendation.REVIEW,
        action=ActionKind.TRASH,
        reason="Only crash-report groups older than the log threshold are offered.",
        impact="Historical crash diagnostics disappear after Recycle Bin is emptied.",
        paths=(
            RulePath("local_data", "CrashDumps"),
            RulePath("local_data", "Microsoft/Windows/WER/ReportArchive"),
            RulePath("local_data", "Microsoft/Windows/WER/ReportQueue"),
        ),
        platforms=(PlatformKind.WINDOWS,),
        mode=RuleMode.STALE_CHILDREN,
        age_setting="stale_log_days",
    ),
    RuleSpec(
        id="windows-directx-cache",
        title="DirectX shader cache",
        category="Applications",
        recommendation=Recommendation.RECOMMENDED,
        action=ActionKind.TRASH,
        reason="Compiled DirectX shaders are regenerated by games and graphics applications.",
        impact="Games may stutter while shaders compile again; close games first.",
        paths=(RulePath("local_data", "D3DSCache"),),
        platforms=(PlatformKind.WINDOWS,),
    ),
    RuleSpec(
        id="windows-visual-studio-cache",
        title="Visual Studio component and service caches",
        category="Developer",
        recommendation=Recommendation.REVIEW,
        action=ActionKind.TRASH,
        reason="Component-model and ServiceHub caches are generated by Visual Studio.",
        impact="Visual Studio rebuilds indexes on next launch; close it first.",
        paths=(
            RulePath("local_data", "Microsoft/VisualStudio/*/ComponentModelCache"),
            RulePath("local_data", "Microsoft/VisualStudio/Services"),
            RulePath("local_data", "Microsoft/VSCommon/MEFCacheBackup"),
        ),
        platforms=(PlatformKind.WINDOWS,),
        processes=("devenv.exe", "ServiceHub.Host.dotnet.x64.exe", "MSBuild.exe"),
    ),
    RuleSpec(
        id="windows-nuget-cache",
        title="NuGet global package cache",
        category="Developer",
        recommendation=Recommendation.REVIEW,
        action=ActionKind.TRASH,
        reason="NuGet packages can normally be restored from configured feeds.",
        impact="Offline builds fail; private or removed packages may not restore.",
        paths=(
            RulePath("home", ".nuget/packages"),
            RulePath("local_data", "NuGet/v3-cache"),
        ),
        platforms=(PlatformKind.WINDOWS,),
        processes=("dotnet.exe", "devenv.exe", "MSBuild.exe"),
    ),
    RuleSpec(
        id="windows-browser-caches",
        title="Browser HTTP and code caches",
        category="Applications",
        recommendation=Recommendation.RECOMMENDED,
        action=ActionKind.TRASH,
        reason=(
            "Only cache subdirectories are included; profiles, cookies, sessions, "
            "and bookmarks are excluded."
        ),
        impact="First page loads are slower. Quit browsers before cleanup.",
        paths=(
            RulePath("local_data", "Google/Chrome/User Data/*/Cache"),
            RulePath("local_data", "Google/Chrome/User Data/*/Code Cache"),
            RulePath("local_data", "BraveSoftware/Brave-Browser/User Data/*/Cache"),
            RulePath("local_data", "BraveSoftware/Brave-Browser/User Data/*/Code Cache"),
            RulePath("local_data", "Microsoft/Edge/User Data/*/Cache"),
            RulePath("local_data", "Microsoft/Edge/User Data/*/Code Cache"),
            RulePath("local_data", "Mozilla/Firefox/Profiles/*/cache2"),
        ),
        platforms=(PlatformKind.WINDOWS,),
        processes=("chrome.exe", "brave.exe", "msedge.exe", "firefox.exe"),
    ),
    RuleSpec(
        id="windows-electron-caches",
        title="VS Code, Slack, Discord, and Teams caches",
        category="Applications",
        recommendation=Recommendation.RECOMMENDED,
        action=ActionKind.TRASH,
        reason="Only named Cache, Code Cache, GPUCache, and CachedData directories are included.",
        impact="Quit affected apps; they rebuild caches on next launch.",
        paths=(
            RulePath("roaming_data", "Code/Cache"),
            RulePath("roaming_data", "Code/CachedData"),
            RulePath("roaming_data", "Code/Code Cache"),
            RulePath("roaming_data", "Slack/Cache"),
            RulePath("roaming_data", "Slack/Code Cache"),
            RulePath("roaming_data", "discord/Cache"),
            RulePath("roaming_data", "discord/Code Cache"),
            RulePath("roaming_data", "Microsoft/Teams/Cache"),
            RulePath("roaming_data", "Microsoft/Teams/Code Cache"),
            RulePath("roaming_data", "Microsoft/Teams/GPUCache"),
            RulePath(
                "local_data",
                "Packages/MSTeams_8wekyb3d8bbwe/LocalCache/Microsoft/MSTeams/EBWebView/*/Cache",
            ),
            RulePath(
                "local_data",
                "Packages/MSTeams_8wekyb3d8bbwe/LocalCache/Microsoft/MSTeams/"
                "EBWebView/*/Code Cache",
            ),
            RulePath(
                "local_data",
                "Packages/MSTeams_8wekyb3d8bbwe/LocalCache/Microsoft/MSTeams/EBWebView/*/GPUCache",
            ),
        ),
        platforms=(PlatformKind.WINDOWS,),
        processes=("Code.exe", "slack.exe", "Discord.exe", "ms-teams.exe"),
    ),
    RuleSpec(
        id="windows-docker-wsl-data",
        title="Docker Desktop and WSL virtual disks",
        category="Containers",
        recommendation=Recommendation.ADVICE,
        action=ActionKind.ADVICE,
        reason="VHDX files contain complete Linux filesystems, containers, images, and user data.",
        impact="Direct deletion destroys distributions or Docker state.",
        paths=(
            RulePath("local_data", "Docker/wsl/data/ext4.vhdx"),
            RulePath("local_data", "DockerDesktop/vms/0/data/Docker.raw"),
            RulePath("local_data", "Packages/*/LocalState/ext4.vhdx"),
        ),
        platforms=(PlatformKind.WINDOWS,),
        advice=(
            "Use `wsl --list --verbose`, Docker Desktop, and "
            "`docker system df -v`; never delete a VHDX directly."
        ),
    ),
    RuleSpec(
        id="windows-system-cleanup",
        title="Windows-managed temporary and update data",
        category="System",
        recommendation=Recommendation.ADVICE,
        action=ActionKind.ADVICE,
        reason=(
            "Windows Update, Delivery Optimization, and system temp data are "
            "owned by Windows services."
        ),
        impact="Manual deletion can break updates or servicing.",
        paths=(
            RulePath("system_root", "SoftwareDistribution/Download"),
            RulePath("system_root", "Temp"),
            RulePath("program_data", "Microsoft/Windows/DeliveryOptimization/Cache"),
        ),
        platforms=(PlatformKind.WINDOWS,),
        advice="Use Settings > System > Storage > Cleanup recommendations or Storage Sense.",
    ),
)


def rules_for(platform: PlatformKind) -> tuple[RuleSpec, ...]:
    platform_rules = MACOS_RULES if platform is PlatformKind.MACOS else WINDOWS_RULES
    return tuple(rule for rule in (*COMMON_RULES, *platform_rules) if platform in rule.platforms)
