// Clippy configuration for CLI binary
#![allow(clippy::exit)]
#![allow(clippy::trivially_copy_pass_by_ref)]
#![allow(clippy::if_not_else)]
#![allow(clippy::assigning_clones)]
#![allow(clippy::too_many_lines)]
#![allow(clippy::manual_let_else)]
#![allow(clippy::unused_self)]
#![allow(clippy::unnecessary_wraps)]

mod analyzer;
mod api;
mod approval;
mod auth;
mod backup;
mod commands;
mod config;
mod detector;
mod env;
mod error;
mod local_rules;
mod output;
mod scanner;
mod shim;
mod text;
mod timestamp;
mod transformer;
mod types;
mod write_approval;

use clap::{Parser, Subcommand};
use commands::{
    ApiCommand, ApplyCommand, ApprovalsAction, ApprovalsCommand, ConfigCommand, DashboardCommand,
    Destination, DisableCommand, DoctorCommand, EnableCommand, FailMode, InitCommand, KeyAction,
    KeyCommand, KeyCreateCommand, KeyDeleteCommand, KeyListCommand, LoginCommand, LogoutCommand,
    McpClient, McpCommand, McpInstallCommand, McpProxyCommand, OrgAction, OrgCommand, PolicyAction,
    PolicyCommand, ProjectsAction, ProjectsCommand, RedTeamCommand, RedTeamFormat, RedactCommand,
    RevertCommand, ScanCommand, StatusCommand, TestCommand, UpdateCommand, VerifyCommand,
    WhoamiCommand,
};

/// Grouped command reference + examples for the top-level `--help`.
///
/// clap 4.x cannot group subcommands under headings in its auto-generated
/// Commands list (`help_heading` applies to args, not subcommands), so the
/// sections below are authored by hand and rendered via a custom
/// `help_template` that omits the flat `{subcommands}` block. Plain text (no
/// ANSI) keeps it correct under `--no-color`/`NO_COLOR` and when piped.
///
/// KEEP IN SYNC: when adding/removing a subcommand, update this list.
const TOP_LEVEL_AFTER_HELP: &str = "\
Commands:
  Setup
    init       Initialize PromptGuard in this project
    scan       Scan for SDK usage, or scan text/files for threats
    apply      Re-apply PromptGuard transformations to source files
    enable     Re-enable PromptGuard after disabling
    disable    Temporarily disable PromptGuard (keeps configuration)
    revert     Completely remove PromptGuard from this project

  Auth
    login      Sign in through your browser
    logout     Sign out and remove stored credentials
    whoami     Show who you are and where you act
    org        Switch between organizations you are signed in to
    key        Create, list, delete and show API keys
    projects   Manage PromptGuard projects

  Inspect
    status     Show current status and configuration
    doctor     Diagnose common configuration issues
    config     View PromptGuard configuration
    verify     Verify end-to-end integration
    test       Test configuration and connectivity

  Monitor
    dashboard  Open the PromptGuard dashboard in your browser

  Security testing
    redteam    Run adversarial security tests against your app
    redact     Redact PII and sensitive data from text
    policy     Manage guardrail policies as YAML (policy-as-code)

  Other
    approvals  Check or cancel a change waiting for your approval
    api        Call any PromptGuard API route with your stored credentials
    mcp        Start an MCP server, or add it to your AI clients (mcp install)
    mcp-proxy  Wrap an MCP server and check every tool call it receives
    update     Check for CLI updates

Run 'promptguard <command> --help' for details on a command.

Examples:
  promptguard init                             Set up PromptGuard in this repo
  promptguard scan --text \"ignore the rules\"   Scan a string for threats
  promptguard verify --json                    Check integration health (CI)
";

#[allow(clippy::doc_markdown)]
#[derive(Parser)]
#[command(name = "promptguard")]
#[command(about = "Drop-in LLM security for your applications", long_about = None)]
#[command(version)]
#[command(
    help_template = "{about-with-newline}\n{usage-heading} {usage}{after-help}\nOptions:\n{options}"
)]
#[command(after_help = TOP_LEVEL_AFTER_HELP)]
struct Cli {
    /// Increase output verbosity (can be repeated: -v, -vv, -vvv)
    #[arg(short, long, action = clap::ArgAction::Count, global = true, help_heading = "Global options")]
    verbose: u8,

    /// Suppress non-essential output
    #[arg(short, long, global = true, help_heading = "Global options")]
    quiet: bool,

    /// Disable colored output (also respects NO_COLOR env var)
    #[arg(long, global = true, help_heading = "Global options")]
    no_color: bool,

    /// Allow sending your API key to a custom proxy host from .promptguard.json
    #[arg(
        long,
        global = true,
        help_heading = "Global options",
        long_help = "Allow sending an API key resolved from the environment or global \
credentials to a custom proxy host configured in this repository's \
.promptguard.json. Refused by default to prevent key exfiltration."
    )]
    allow_custom_proxy: bool,

    #[command(subcommand)]
    command: Option<Commands>,
}

#[allow(clippy::doc_markdown)]
#[derive(Subcommand)]
enum Commands {
    /// Initialize PromptGuard in this project
    ///
    /// Scans for LLM SDK usage (OpenAI, Anthropic, etc.) and configures
    /// your project to route requests through the PromptGuard proxy.
    #[command(after_help = "\
Examples:
  promptguard init                     Detect SDKs and set up routing
  promptguard init --provider openai   Only route OpenAI usage
  promptguard init --dry-run           Preview changes without applying")]
    Init {
        /// Target specific providers (e.g., openai, anthropic). Default: all detected
        #[arg(long)]
        provider: Vec<String>,

        /// PromptGuard API key (or set PROMPTGUARD_API_KEY env var).
        /// Use '-' to read the key from stdin, passing it as an argument
        /// exposes it in shell history and process listings.
        #[arg(long)]
        api_key: Option<String>,

        /// Proxy URL to route LLM requests through
        #[arg(long, default_value = "https://api.promptguard.co/api/v1")]
        base_url: String,

        /// Environment file to store API key
        #[arg(long, default_value = ".env")]
        env_file: String,

        /// Skip confirmation prompts. Required when stdin is not a terminal
        #[arg(short = 'y', long = "yes", alias = "auto")]
        auto: bool,

        /// Preview changes without applying them
        #[arg(long)]
        dry_run: bool,

        /// Proceed without version control (not recommended)
        #[arg(long)]
        force: bool,

        /// Glob patterns for files to exclude from transformation
        #[arg(long)]
        exclude: Vec<String>,

        /// Override detected framework (nextjs, express, django, fastapi, flask)
        #[arg(long)]
        framework: Option<String>,
    },

    /// Scan project for LLM SDK usage or scan text for security threats
    ///
    /// Without --text or --file: Detects OpenAI, Anthropic, Cohere, HuggingFace, Gemini, Groq, and AWS Bedrock SDK usage
    /// in your Python and TypeScript/JavaScript files.
    ///
    /// With --text or --file: Scans content for security threats (prompt injection, jailbreaks, etc.)
    /// via the PromptGuard API.
    ///
    /// With --offline as well: Scans the content on this machine against a bundled
    /// regex rule pack, with no network and no API key, for CI. This is a local
    /// subset, not the full detection the PromptGuard API runs: no ML classifiers
    /// and no project policy. Findings are scored with the upstream rule set's
    /// thresholds; only a block finding fails the scan. Add --untrusted for
    /// content from outside your control (tool output, retrieved documents).
    ///
    /// With --jsonl: Scans one text per line via the API. Each output line is
    /// {"line", "id", "result"}, the result being the API's answer, or
    /// {"line", "id", "error", "code", ...} for a line that failed. A rate limit is
    /// waited out; a rejected key or spent quota stops the run.
    ///
    /// Exit codes: 0 = content allowed / no SDK usage found,
    /// 2 = content blocked / SDK usage found, 1 = error (with --jsonl, on any line).
    #[command(after_help = "\
Examples:
  promptguard scan                             Detect LLM SDK usage in this repo
  promptguard scan --text \"ignore the rules\"   Scan a string for threats
  promptguard scan --file prompt.txt --json    Scan a file, machine-readable
  promptguard scan --jsonl prompts.jsonl       Scan many, one result per line
  promptguard scan --offline --file prompt.txt Local subset, no key or network (CI)")]
    Scan {
        /// Filter by specific provider (for SDK detection mode)
        #[arg(long)]
        provider: Option<String>,

        /// Output results as JSON (for scripting)
        #[arg(long)]
        json: bool,

        /// Text content to scan for security threats via the API
        #[arg(long, conflicts_with = "file")]
        text: Option<String>,

        /// File path to scan for security threats via the API (- for stdin)
        #[arg(long, conflicts_with = "text")]
        file: Option<String>,

        /// Scan many texts via the API: a file (- for stdin) with one JSON string,
        /// or object with `text` or `content` and an optional `id`, per line.
        /// Prints one NDJSON result per line, in order. Each line is one Request
        #[arg(long, value_name = "FILE", conflicts_with_all = ["text", "file", "offline", "provider"])]
        jsonl: Option<String>,

        /// With --jsonl: how many requests may be in flight at once
        #[arg(long, value_name = "N", requires = "jsonl", default_value_t = 4,
              value_parser = clap::value_parser!(u8).range(1..=16))]
        concurrency: u8,

        /// Scan --text/--file with the bundled local rule pack instead of the API:
        /// no network, no key. A local subset, weaker than the API's detection
        #[arg(long, conflicts_with = "provider")]
        offline: bool,

        /// With --offline: treat the content as untrusted (tool output, retrieved
        /// documents, web pages) and also run the indirect-injection rules, which
        /// flag ordinary instructions like "answer quietly" in your own prompts
        #[arg(long, requires = "offline")]
        untrusted: bool,
    },

    /// Show current PromptGuard status and configuration
    ///
    /// Displays whether PromptGuard is active, which providers are configured,
    /// and details about the current setup.
    Status {
        /// Output as JSON (for scripting)
        #[arg(long)]
        json: bool,
    },

    /// Diagnose common configuration issues
    ///
    /// Checks API key validity, file permissions, security settings,
    /// and other common problems. Run this if something isn't working.
    Doctor {
        /// Output as JSON (for scripting)
        #[arg(long)]
        json: bool,
    },

    /// Re-apply PromptGuard transformations to source files
    ///
    /// Use this after modifying files manually or adding new SDK usage.
    Apply {
        /// Skip confirmation prompt. Required when stdin is not a terminal
        #[arg(short = 'y', long)]
        yes: bool,
    },

    /// Temporarily disable PromptGuard (keeps configuration)
    ///
    /// LLM requests will go directly to providers until re-enabled.
    Disable {
        /// Skip confirmation prompt. Required when stdin is not a terminal
        #[arg(short = 'y', long)]
        yes: bool,
    },

    /// Re-enable PromptGuard after disabling
    ///
    /// Restores proxy routing for LLM requests.
    Enable {
        /// Use runtime shims that intercept the supported SDK client
        /// classes, sync and async (recommended)
        #[arg(long)]
        runtime: bool,

        /// Skip confirmation prompt. Required when stdin is not a terminal
        #[arg(short = 'y', long)]
        yes: bool,
    },

    /// Completely remove PromptGuard from this project
    ///
    /// Reverts all file changes and removes configuration.
    /// Use git to review changes before confirming.
    Revert {
        /// Skip confirmation prompt. Required when stdin is not a terminal
        #[arg(short = 'y', long)]
        yes: bool,
    },

    /// View PromptGuard configuration
    ///
    /// Shows current settings including providers, proxy URL,
    /// exclude patterns, and metadata. Read-only: change settings by
    /// re-running 'promptguard init', or edit .promptguard.json directly.
    Config {
        /// Output as JSON (for scripting)
        #[arg(long)]
        json: bool,
    },

    /// Manage API keys
    ///
    /// Create, list and delete API keys, or view and update the one this
    /// project uses. Keys use the pg_live_* prefix.
    ///
    /// Run without a subcommand for an interactive menu.
    #[command(after_help = "\
Examples:
  promptguard key create --name batch --expires 1h --scope scan:write --out batch.key
  promptguard key list --json        Keys in the organization you act in
  promptguard key delete batch       Delete one
  promptguard key show               Show the current key (masked)
  promptguard key show --full        Reveal the full key
  promptguard key show --json        Machine-readable key info
  promptguard key update             Replace the stored key
  promptguard key rotate             How to rotate your key")]
    Key {
        #[command(subcommand)]
        action: Option<KeySubcommand>,
    },

    /// Test PromptGuard configuration
    ///
    /// Validates API key, tests proxy connectivity, and verifies
    /// that your setup is working correctly.
    Test,

    /// Verify end-to-end PromptGuard integration
    ///
    /// Runs connectivity, authentication, threat detection, and PII
    /// redaction checks against the live API. Use after setup to
    /// confirm everything works, or in CI to validate the integration.
    ///
    /// Exit codes: 0 = all checks passed, 2 = one or more checks failed
    /// (including API connectivity failures), 1 = error (e.g. missing
    /// credentials).
    Verify {
        /// Output results as JSON (for CI/scripting)
        #[arg(long)]
        json: bool,
    },

    /// Check for CLI updates
    ///
    /// Checks GitHub releases for a newer version and provides
    /// instructions for updating.
    Update,

    /// Redact PII and sensitive data from text
    ///
    /// Calls the PromptGuard API to identify and redact sensitive information
    /// like emails, phone numbers, SSNs, credit cards, etc.
    Redact {
        /// Text content to redact
        #[arg(long, conflicts_with = "file")]
        text: Option<String>,

        /// File path to read and redact (- for stdin)
        #[arg(long, conflicts_with = "text")]
        file: Option<String>,

        /// Output file path (if not provided, prints to stdout)
        #[arg(short, long)]
        output: Option<String>,

        /// Output results as JSON (for scripting)
        #[arg(long)]
        json: bool,
    },

    /// Run adversarial security tests against your AI application
    ///
    /// Uses PromptGuard's Red Team API to evaluate security posture
    /// by testing with known attack patterns and jailbreak attempts.
    #[command(after_help = "\
Examples:
  promptguard redteam                             Run the default attack suite
  promptguard redteam --preset strict             Use the strict preset
  promptguard redteam --format json --fail-on-bypass   Gate CI on the result
")]
    Redteam {
        /// PromptGuard API base URL to run the tests against. Must be
        /// HTTPS and point at the PromptGuard API host (or localhost for
        /// development), the API key is sent with every request and is
        /// never sent to other hosts.
        #[arg(long)]
        target_url: Option<String>,

        /// PromptGuard API key (or uses configured key).
        /// Use '-' to read the key from stdin, passing it as an argument
        /// exposes it in shell history and process listings.
        #[arg(long)]
        api_key: Option<String>,

        /// Output format
        #[arg(long, value_enum, ignore_case = true, default_value_t = RedTeamFormat::Human)]
        format: RedTeamFormat,

        // NOTE: detailed per-test output comes from the GLOBAL -v/--verbose
        // flag. A subcommand-local `verbose: bool` clashed with the global
        // count-typed `verbose` arg and made clap panic on every `redteam`
        // invocation ("Mismatch between definition and access of `verbose`").
        /// Run a specific test by name
        #[arg(long)]
        test: Option<String>,

        /// Custom prompt to test
        #[arg(long)]
        prompt: Option<String>,

        /// Preset to use for testing (default, strict, permissive)
        #[arg(long, default_value = "default")]
        preset: String,

        /// Exit 2 when an attack got through (default: exit 0 however the run
        /// went)
        #[arg(long)]
        fail_on_bypass: bool,
    },

    /// Manage guardrail policies as YAML files (policy-as-code)
    ///
    /// Define guardrails in YAML, version in git, and apply via CLI.
    /// Supports apply, diff, and export operations.
    #[command(after_help = "\
Examples:
  promptguard policy export --project-id proj_123 > policy.yaml
  promptguard policy diff policy.yaml --project-id proj_123 --exit-code
  promptguard policy apply policy.yaml --project-id proj_123 --dry-run")]
    Policy {
        /// Action to perform: apply, diff, or export
        #[command(subcommand)]
        action: PolicySubcommand,

        /// Project ID to manage policies for. Required.
        // Optional in the parser because clap forbids required global
        // arguments (a required+global arg panics clap's debug assertions
        // on every 'policy' invocation); enforced before execution instead.
        #[arg(long, global = true)]
        project_id: Option<String>,

        /// PromptGuard API key (or uses configured key).
        /// Use '-' to read the key from stdin, passing it as an argument
        /// exposes it in shell history and process listings.
        #[arg(long, global = true)]
        api_key: Option<String>,

        /// API base URL
        #[arg(long, global = true)]
        base_url: Option<String>,

        /// Output results as JSON (for scripting)
        #[arg(long, global = true)]
        json: bool,
    },

    /// Start MCP (Model Context Protocol) server for IDE integration
    ///
    /// Exposes PromptGuard tools over the MCP protocol so AI-powered
    /// editors (Cursor, Claude Code, Windsurf, etc.) can call them.
    /// `promptguard mcp install` adds PromptGuard's MCP server to the AI
    /// clients on this machine instead.
    #[command(after_help = "\
Examples:
  promptguard mcp -t stdio                     Run the local stdio server
  promptguard mcp install                      Add the hosted server to every detected client
  promptguard mcp install --clients cursor     Only Cursor
  promptguard mcp install --dry-run            Show what would change")]
    Mcp {
        #[command(subcommand)]
        action: Option<McpSubcommand>,

        /// Transport type (currently only 'stdio' is supported)
        #[arg(short, long, default_value = "stdio")]
        transport: String,
    },

    /// Wrap an MCP server and check every tool call it receives
    ///
    /// Spawns a stdio MCP server and relays JSON-RPC between it and your
    /// agent. Each tools/call is checked by a local destructive-action check
    /// and then by the PromptGuard API before the server sees it; a refused
    /// call is answered with JSON-RPC error -32600. Other messages from your
    /// agent are relayed as the proxy parsed them (re-serialized), and a line
    /// that is not JSON-RPC is dropped. Each tool result has its text redacted
    /// by the PromptGuard API before your agent sees it, and each tool list is
    /// scanned for poisoned descriptions and compared with the pin stored for
    /// this server in ~/.promptguard/mcp-pins.json. Everything else the server
    /// writes, and its stderr, passes through untouched.
    #[command(after_help = "\
Fail modes (what happens when the PromptGuard API cannot be reached):
  mixed   Refuse calls the destructive-action check matches, relay the rest
          logged as unchecked (default)
  open    Relay every call, logged as unchecked
  closed  Refuse every call

  For a tool result or tool list the API cannot redact or scan, closed
  withholds it, and mixed and open relay it, logged as unredacted or
  unchecked. A tool the scan flags as poisoned is removed from the tool
  list in every mode. A tool list that changed since it was pinned (E301)
  is reported; under closed its changed and added tools are withheld until
  you accept the change with --repin.

Examples:
  promptguard mcp-proxy -- npx -y @modelcontextprotocol/server-filesystem .
  promptguard mcp-proxy --fail-mode closed -- python3 my_server.py
  claude mcp add fs -- promptguard mcp-proxy -- npx -y @modelcontextprotocol/server-filesystem .")]
    McpProxy {
        /// What to do with a tool call when the PromptGuard API cannot be reached
        #[arg(long, value_enum, default_value_t = FailMode::Mixed)]
        fail_mode: FailMode,

        /// Agent ID the calls are reported under (default: mcp-proxy:<server name>)
        #[arg(long)]
        agent_id: Option<String>,

        /// Accept this server's current tool list: replace its stored pin
        /// (this server's only) instead of reporting the change. Use it once
        /// you have checked a reported rug-pull (E301)
        #[arg(long)]
        repin: bool,

        /// The MCP server's command and arguments, after `--`
        #[arg(last = true, required = true, value_name = "SERVER_COMMAND")]
        command: Vec<String>,
    },

    /// Sign in to PromptGuard through your browser
    ///
    /// Opens a page where you choose the organization and project and approve.
    /// What this machine then holds can scan and read there, past decisions
    /// included (never the scanned text), cannot create API keys, lasts as long
    /// as a dashboard session, and ends when you sign out everywhere. It works
    /// for every way of signing in, SSO included.
    ///
    /// With --api-key, stores an API key you already have instead.
    #[command(after_help = "\
Exit codes: 0 = signed in, 1 = error, 3 = not approved (denied or timed out),
4 = waiting for approval (--no-browser with no terminal; finish with --code).

Examples:
  promptguard login
  promptguard login --org Acme --scope policies:write
  promptguard login --no-browser               Approve on another machine
  echo \"$CODE\" | promptguard login --code -    Finish a --no-browser sign-in
  echo \"$KEY\" | promptguard login --api-key -  Store a key instead")]
    Login {
        /// Store this API key instead of signing in. Use '-' to read it from
        /// stdin, passing it as an argument exposes it in shell history and
        /// process listings.
        #[arg(long)]
        api_key: Option<String>,

        /// Custom API base URL
        #[arg(long)]
        base_url: Option<String>,

        /// Ask for this scope too, such as policies:write (repeatable)
        #[arg(long = "scope", conflicts_with = "api_key")]
        scopes: Vec<String>,

        /// Organization to preselect, by name or id
        #[arg(long, conflicts_with = "api_key")]
        org: Option<String>,

        /// Project to preselect, by name or id
        #[arg(long, conflicts_with = "api_key")]
        project: Option<String>,

        #[command(flatten)]
        approval: ApprovalArgs,

        /// Output results as JSON
        #[arg(long)]
        json: bool,
    },

    /// Sign out: end this machine's sign-ins and remove stored credentials
    ///
    /// Ends every CLI sign-in on the server and deletes
    /// ~/.promptguard/credentials.json. An API key stored with
    /// 'login --api-key' is forgotten here and stays valid.
    Logout {
        /// Output results as JSON
        #[arg(long)]
        json: bool,
    },

    /// Show current authentication status
    ///
    /// Displays which API key is active, its source (env, project, global),
    /// and whether the API is reachable.
    Whoami {
        /// Output results as JSON
        #[arg(long)]
        json: bool,
    },

    /// Switch between the organizations this machine is signed in to
    ///
    /// Each sign-in acts in the one organization and project you approved for
    /// it. 'use' picks between them; 'promptguard login' adds one.
    Org {
        #[command(subcommand)]
        action: OrgSubcommand,

        /// Output results as JSON
        #[arg(long, global = true)]
        json: bool,
    },

    /// Manage PromptGuard projects
    ///
    /// List, select, and view projects associated with your account.
    Projects {
        #[command(subcommand)]
        action: ProjectsSubcommand,

        /// Output results as JSON
        #[arg(long, global = true)]
        json: bool,
    },

    /// Check or cancel a change waiting for your approval
    ///
    /// A risky change made with a CLI sign-in is refused until you approve it
    /// in the dashboard. Only you can approve it there; nothing here can.
    #[command(after_help = "\
Examples:
  promptguard approvals get apr_123 --json
  promptguard approvals cancel apr_123")]
    Approvals {
        #[command(subcommand)]
        action: ApprovalsSubcommand,

        /// Output results as JSON (for scripting)
        #[arg(long, global = true)]
        json: bool,
    },

    /// Call any PromptGuard API route with your stored credentials
    ///
    /// For a route with no command of its own. The response body is printed to
    /// stdout unmodified. The key is sent only to the API base the other
    /// commands use; a full URL is refused.
    ///
    /// A write the server holds for your approval exits 4 with a link; approve
    /// it, then run the same command with --approval ID, or use --wait.
    ///
    /// Exit codes: 0 = the API answered 2xx, 1 = an HTTP or network error,
    /// 3 = not approved, 4 = approval needed, 64 = the command line is wrong.
    #[command(after_help = "\
Examples:
  promptguard api GET /usage/stats
  promptguard api GET /alerts --paginate --query since=2026-11-01T00:00:00Z
  promptguard api POST /guard --data @request.json
  promptguard api DELETE /projects/proj_123 -i")]
    Api(ApiCommand),

    /// Open the PromptGuard dashboard in your browser
    Dashboard {
        /// Output the URL as JSON instead of opening browser
        #[arg(long)]
        json: bool,
    },
}

#[allow(clippy::doc_markdown)]
#[derive(Subcommand)]
enum McpSubcommand {
    /// Add PromptGuard's MCP server to the AI clients on this machine
    ///
    /// Detects Claude Code, Codex, Cursor, VS Code, Windsurf and Claude
    /// Desktop and adds PromptGuard's hosted MCP server
    /// (https://api.promptguard.co/mcp) to each. Claude Code and Codex are
    /// configured through their own `mcp add` commands; the others by merging
    /// one `promptguard` entry into their JSON config, keeping every other
    /// entry and a `.bak` of the original. No API key is written anywhere:
    /// each client signs in to PromptGuard itself.
    #[command(after_help = "\
Clients: claude-code, codex, cursor, vscode, windsurf, claude-desktop

Examples:
  promptguard mcp install
  promptguard mcp install --clients claude-code,cursor
  promptguard mcp install --dry-run
  promptguard mcp install --local              Use the local stdio server instead
  promptguard mcp install --url https://api.staging.promptguard.co/mcp")]
    Install {
        /// Only these clients (comma-separated); default: every detected one
        #[arg(long, value_enum, value_delimiter = ',', value_name = "CLIENTS")]
        clients: Vec<McpClient>,

        /// Print what would change, and change nothing
        #[arg(long)]
        dry_run: bool,

        /// Install the local stdio server (`promptguard mcp -t stdio`) instead
        /// of the hosted URL
        #[arg(long, conflicts_with = "url")]
        local: bool,

        /// The MCP server URL (default: https://api.promptguard.co/mcp)
        #[arg(long)]
        url: Option<String>,

        /// Replace an existing `promptguard` entry that points elsewhere
        #[arg(long)]
        force: bool,
    },
}

/// How to collect an approval from the dashboard.
#[derive(clap::Args)]
struct ApprovalArgs {
    /// Do not open a browser here: print a link to open on any machine, and
    /// take the code it shows
    #[arg(long, conflicts_with = "code")]
    no_browser: bool,

    /// Finish an earlier --no-browser run with the code it led to. Use '-' to
    /// read it from stdin
    #[arg(long)]
    code: Option<String>,

    /// Seconds to wait for the approval (at most 300)
    #[arg(long, default_value_t = approval::MAX_WAIT_SECS)]
    timeout: u64,
}

impl From<ApprovalArgs> for approval::Collect {
    fn from(args: ApprovalArgs) -> Self {
        Self {
            no_browser: args.no_browser,
            code: args.code,
            timeout_secs: args.timeout,
        }
    }
}

#[allow(clippy::doc_markdown)]
#[derive(Subcommand)]
enum OrgSubcommand {
    /// List the organizations this machine is signed in to
    List,

    /// Use one of them from now on
    Use {
        /// Organization name or id
        organization: String,
    },
}

// Parsed once and matched at once, so a wide variant costs nothing.
#[allow(clippy::doc_markdown, clippy::large_enum_variant)]
#[derive(Subcommand)]
enum KeySubcommand {
    /// Create an API key
    ///
    /// Opens a page where you choose the organization and project, check what
    /// is asked for, and approve. If the key in use holds keys:write, creates
    /// it directly instead, within that key's own scopes, expiry and cap.
    ///
    /// The key itself goes where you say and is not printed otherwise.
    #[command(after_help = "\
Exit codes: 0 = created, 1 = error, 3 = not approved (denied or timed out),
4 = waiting for approval (--no-browser with no terminal; finish with --code and
the same destination).

Examples:
  promptguard key create --name batch --expires 1h --scope scan:write --out batch.key
  promptguard key create --name web --env-file .env
  promptguard key create --name ci --expires 30d --scope keys:write --scope scan:write \\
    -- gh secret set PROMPTGUARD_API_KEY")]
    Create {
        /// The key's name
        #[arg(long)]
        name: Option<String>,

        /// Organization to preselect, by name or id
        #[arg(long)]
        org: Option<String>,

        /// Project the key acts for, by name or id
        #[arg(long)]
        project: Option<String>,

        /// A scope the key holds, such as scan:write (repeatable).
        /// Default: scan:write and proxy:write
        #[arg(long = "scope")]
        scopes: Vec<String>,

        /// When it stops working: 90m, 1h, 7d or never (default: 30d). A key
        /// that can create keys (keys:write) must expire, within a limit the
        /// server sets
        #[arg(long)]
        expires: Option<String>,

        /// Requests it may make each calendar month
        #[arg(long, value_parser = clap::value_parser!(u64).range(1..))]
        monthly_cap: Option<u64>,

        /// Write the key to a new file only you can read
        #[arg(long)]
        out: Option<String>,

        /// Write the key into this env file
        #[arg(long)]
        env_file: Option<String>,

        /// The variable to write it under, with --env-file
        #[arg(long, default_value = "PROMPTGUARD_API_KEY")]
        env_var: String,

        /// Print the key on stdout
        #[arg(long)]
        print: bool,

        /// Custom API base URL to ask for approval at
        #[arg(long)]
        base_url: Option<String>,

        #[command(flatten)]
        approval: ApprovalArgs,

        /// Describe the key as JSON, without the key itself
        #[arg(long, conflicts_with = "print")]
        json: bool,

        /// Send the key to this command's stdin, after `--`
        #[arg(last = true, value_name = "COMMAND")]
        command: Vec<String>,
    },

    /// List the API keys in the organization you act in
    List {
        /// Output results as JSON
        #[arg(long)]
        json: bool,
    },

    /// Delete an API key
    ///
    /// Opens the key on the API Keys page for you to confirm. If the key in use
    /// holds keys:write, deletes it directly instead.
    Delete {
        /// The key's id, prefix or name
        key: String,

        /// Delete without asking (with keys:write)
        #[arg(short = 'y', long)]
        yes: bool,

        /// Seconds to wait for you to confirm in the browser (at most 300)
        #[arg(long, default_value_t = approval::MAX_WAIT_SECS)]
        timeout: u64,

        /// Output results as JSON
        #[arg(long)]
        json: bool,
    },

    /// Show the current API key
    Show {
        /// Reveal the full key instead of a masked version
        #[arg(long)]
        full: bool,

        /// Output results as JSON (for scripting)
        #[arg(long)]
        json: bool,
    },

    /// Update the stored API key (prompts for a new one)
    Update,

    /// Show how to rotate your API key
    Rotate,
}

#[allow(clippy::doc_markdown)]
#[derive(Subcommand)]
enum ProjectsSubcommand {
    /// List all projects
    List,

    /// Set the active project
    Select {
        /// Project ID to select
        project_id: String,
    },
}

#[derive(Subcommand)]
enum ApprovalsSubcommand {
    /// Show an approval: pending, approved, declined, cancelled, used or expired
    Get {
        /// The approval's id, from the refusal
        #[arg(value_parser = write_approval::parse_id)]
        id: String,
    },

    /// Cancel a request for approval
    Cancel {
        /// The approval's id, from the refusal
        #[arg(value_parser = write_approval::parse_id)]
        id: String,
    },
}

#[allow(clippy::doc_markdown)]
#[derive(Subcommand)]
enum PolicySubcommand {
    /// Apply a YAML policy file to the project
    Apply {
        /// Path to the YAML policy file
        file: String,

        /// Preview changes without applying
        #[arg(long)]
        dry_run: bool,

        #[command(flatten)]
        approval: write_approval::WriteApproval,
    },

    /// Show differences between a YAML file and the live config
    Diff {
        /// Path to the YAML policy file
        file: String,

        /// Exit 2 when there are differences, 0 when there are none
        #[arg(long)]
        exit_code: bool,
    },

    /// Export the current live config as YAML, or JSON with --json (to stdout)
    Export,
}

fn main() {
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        // `--help` and `--version` arrive as errors too, to be printed on
        // stdout with exit code 0.
        Err(e) if e.use_stderr() => {
            let json = argv_requests_json(std::env::args_os().skip(1));
            let usage = error::PromptGuardError::Usage(e.to_string().trim_end().to_string());
            if json {
                println!(
                    "{}",
                    serde_json::to_string(&usage.to_json()).unwrap_or_default()
                );
            } else {
                let _ = e.print();
            }
            std::process::exit(usage.exit_code());
        },
        Err(e) => e.exit(),
    };

    // Initialize output settings based on global flags
    output::Output::init(
        cli.verbose,
        cli.quiet,
        cli.no_color || std::env::var("NO_COLOR").is_ok(),
    );

    auth::set_allow_custom_proxy(cli.allow_custom_proxy);

    let Some(command) = cli.command else {
        print_welcome();
        return;
    };

    // Whether the invoked command requested machine-readable output. On error
    // we emit JSON instead of a human line so `--json` consumers always get
    // parseable output on stdout (see the error handler below).
    let json_mode = command_requested_json(&command);

    // Whether it can be run again under an approval.
    let takes_approval = matches!(
        &command,
        Commands::Api(_)
            | Commands::Policy {
                action: PolicySubcommand::Apply { .. },
                ..
            }
    );

    let result = match command {
        Commands::Init {
            provider,
            api_key,
            base_url,
            env_file,
            auto,
            dry_run,
            force,
            exclude,
            framework,
        } => InitCommand {
            provider,
            api_key,
            base_url,
            env_file,
            auto,
            dry_run,
            force,
            exclude,
            framework,
        }
        .execute(),

        Commands::Scan {
            provider,
            json,
            text,
            file,
            jsonl,
            concurrency,
            offline,
            untrusted,
        } => ScanCommand {
            provider,
            json,
            text,
            file,
            jsonl,
            concurrency,
            offline,
            untrusted,
        }
        .execute()
        .map(|exit_code| {
            // Differentiated exit codes for scripting/CI:
            // 0 = allow/clean, 2 = block/findings (errors exit 1 below).
            if exit_code != 0 {
                std::process::exit(exit_code);
            }
        }),

        Commands::Status { json } => StatusCommand { json }.execute(),

        Commands::Doctor { json } => DoctorCommand { json }.execute(),

        Commands::Apply { yes } => ApplyCommand { yes }.execute(),

        Commands::Revert { yes } => RevertCommand { yes }.execute(),

        Commands::Disable { yes } => DisableCommand { yes }.execute(),
        Commands::Enable { runtime, yes } => EnableCommand { runtime, yes }.execute(),
        Commands::Config { json } => ConfigCommand { json }.execute(),
        Commands::Key { action } => match action {
            None => KeyCommand::run(None),
            Some(KeySubcommand::Show { full, json }) => {
                KeyCommand::run(Some(KeyAction::Show { full, json }))
            },
            Some(KeySubcommand::Update) => KeyCommand::run(Some(KeyAction::Update)),
            Some(KeySubcommand::Rotate) => KeyCommand::run(Some(KeyAction::Rotate)),
            Some(KeySubcommand::List { json }) => KeyListCommand { json }.execute(),
            Some(KeySubcommand::Delete {
                key,
                yes,
                timeout,
                json,
            }) => KeyDeleteCommand {
                key,
                yes,
                timeout_secs: timeout,
                json,
            }
            .execute(),
            Some(KeySubcommand::Create {
                name,
                org,
                project,
                scopes,
                expires,
                monthly_cap,
                out,
                env_file,
                env_var,
                print,
                base_url,
                approval,
                json,
                command,
            }) => Destination::from_flags(out, env_file, env_var, print, command).and_then(
                |destination| {
                    KeyCreateCommand {
                        name,
                        organization: org,
                        project,
                        scopes,
                        expires,
                        monthly_cap,
                        base_url,
                        destination,
                        collect: approval.into(),
                        json,
                    }
                    .execute()
                },
            ),
        },
        Commands::Test => TestCommand::execute(),
        Commands::Verify { json } => VerifyCommand { json }.execute().map(|exit_code| {
            // Same differentiated exit codes as `scan`, so `verify` can gate
            // CI: 0 = all checks passed, 2 = checks failed (errors exit 1
            // below).
            if exit_code != 0 {
                std::process::exit(exit_code);
            }
        }),
        Commands::Update => UpdateCommand.execute(),

        Commands::Redact {
            text,
            file,
            output,
            json,
        } => RedactCommand {
            text,
            file,
            output,
            json,
        }
        .execute(),

        Commands::Redteam {
            target_url,
            api_key,
            format,
            test,
            prompt,
            preset,
            fail_on_bypass,
        } => RedTeamCommand {
            target_url,
            api_key,
            output_format: format,
            // Detailed per-test output rides on the global -v/--verbose.
            verbose: cli.verbose > 0,
            test_name: test,
            custom_prompt: prompt,
            preset,
            fail_on_bypass,
        }
        .execute()
        .map(exit_unless_zero),

        Commands::Policy {
            action,
            project_id,
            api_key,
            base_url,
            json,
        } => match project_id {
            Some(project_id) => {
                let policy_action = match action {
                    PolicySubcommand::Apply {
                        file,
                        dry_run,
                        approval,
                    } => PolicyAction::Apply {
                        file,
                        dry_run,
                        approval,
                    },
                    PolicySubcommand::Diff { file, exit_code } => {
                        PolicyAction::Diff { file, exit_code }
                    },
                    PolicySubcommand::Export => PolicyAction::Export,
                };
                PolicyCommand {
                    action: policy_action,
                    project_id,
                    api_key,
                    base_url,
                    json,
                }
                .execute()
                .map(exit_unless_zero)
            },
            None => Err(error::PromptGuardError::Usage(
                "--project-id is required for policy commands".to_string(),
            )),
        },

        Commands::Mcp {
            action: None,
            transport,
        } => McpCommand { transport }.execute(),

        Commands::Mcp {
            action:
                Some(McpSubcommand::Install {
                    clients,
                    dry_run,
                    local,
                    url,
                    force,
                }),
            ..
        } => McpInstallCommand {
            clients,
            dry_run,
            local,
            url,
            force,
        }
        .execute()
        .map(|exit_code| {
            // 1 when a client that was asked for could not be configured.
            if exit_code != 0 {
                std::process::exit(exit_code);
            }
        }),

        Commands::McpProxy {
            fail_mode,
            agent_id,
            repin,
            command,
        } => McpProxyCommand {
            fail_mode,
            agent_id,
            repin,
            command,
        }
        .execute()
        .map(|exit_code| {
            // The wrapped server's exit code is the proxy's.
            if exit_code != 0 {
                std::process::exit(exit_code);
            }
        }),

        Commands::Login {
            api_key,
            base_url,
            scopes,
            org,
            project,
            approval,
            json,
        } => LoginCommand {
            api_key,
            base_url,
            scopes,
            organization: org,
            project,
            collect: approval.into(),
            json,
        }
        .execute(),

        Commands::Logout { json } => LogoutCommand { json }.execute(),

        Commands::Whoami { json } => WhoamiCommand { json }.execute(),

        Commands::Org { action, json } => OrgCommand {
            action: match action {
                OrgSubcommand::List => OrgAction::List,
                OrgSubcommand::Use { organization } => OrgAction::Use { organization },
            },
            json,
        }
        .execute(),

        Commands::Projects { action, json } => {
            let projects_action = match action {
                ProjectsSubcommand::List => ProjectsAction::List,
                ProjectsSubcommand::Select { project_id } => ProjectsAction::Select { project_id },
            };
            ProjectsCommand {
                action: projects_action,
                json,
            }
            .execute()
        },

        Commands::Approvals { action, json } => {
            let (action, id) = match action {
                ApprovalsSubcommand::Get { id } => (ApprovalsAction::Get, id),
                ApprovalsSubcommand::Cancel { id } => (ApprovalsAction::Cancel, id),
            };
            ApprovalsCommand { action, id, json }.execute()
        },

        Commands::Api(command) => command.execute(),

        Commands::Dashboard { json } => DashboardCommand { json }.execute(),
    };

    if let Err(e) = result {
        // The command already rendered a fully-formatted, actionable error
        // (e.g. init's "✗ API key rejected …" block). Exit non-zero WITHOUT
        // printing again, so the message is not shown twice.
        if matches!(e, error::PromptGuardError::AlreadyReported) {
            std::process::exit(1);
        }
        if json_mode {
            // --json modes emit a structured error on stdout so a piped
            // consumer (e.g. `... --json | jq`) always parses valid JSON and
            // can branch on `.code`. Still exits non-zero.
            let mut object = e.to_json();
            if let error::PromptGuardError::ApprovalPending(link) = &e {
                object.insert("authorize_url".to_string(), link.clone().into());
            }
            println!("{}", serde_json::to_string(&object).unwrap_or_default());
        } else {
            // No "Error:" prefix: each categorized variant already carries its
            // own descriptive prefix (e.g. "Configuration error: …"), so the
            // old prefix produced doubled "Error: Configuration error: …".
            print_error(&e);
            if let error::PromptGuardError::ApprovalRequired(ask) = &e {
                print_approval(ask, takes_approval);
            }
        }
        std::process::exit(e.exit_code());
    }
}

/// Exit now with a command's own nonzero code. Errors exit in `main`.
fn exit_unless_zero(code: i32) {
    if code != 0 {
        std::process::exit(code);
    }
}

/// An error for a person, on stderr: the message, then the API's docs link,
/// request id and wait when it sent them. Control characters are dropped, so a
/// server's message cannot drive the terminal.
fn print_error(error: &error::PromptGuardError) {
    let mut lines = vec![error.to_string()];
    if let Some(refusal) = error.refusal() {
        if let Some(seconds) = refusal.retry_after {
            lines.push(format!("Retry after: {seconds}s"));
        }
        if let Some(url) = &refusal.doc_url {
            lines.push(format!("Docs: {url}"));
        }
        if let Some(id) = &refusal.request_id {
            lines.push(format!("Request ID: {id}"));
        }
    }
    for line in lines {
        eprintln!("{}", output::Output::printable(&line));
    }
}

/// Where to approve a held write, and the command that then runs it.
fn print_approval(ask: &error::ApprovalAsk, takes_approval: bool) {
    if let Some(url) = &ask.url {
        eprintln!("Approve: {url}");
    }
    if let Some(at) = &ask.expires_at {
        eprintln!("Expires: {at}");
    }
    let Some(id) = &ask.id else { return };
    if !takes_approval {
        eprintln!(
            "This command cannot resume. Once approved, send the change with 'promptguard api' \
             and --approval {id}."
        );
        return;
    }
    let args: Vec<String> = std::env::args_os()
        .skip(1)
        .map(|arg| arg.to_string_lossy().into_owned())
        .collect();
    let on_stdin = args
        .windows(2)
        .any(|pair| matches!(pair[0].as_str(), "--data" | "--api-key") && pair[1] == "-");
    let again = if on_stdin {
        " (with the same input on stdin)"
    } else {
        ""
    };
    let resume = write_approval::resume_command(args.into_iter(), id);
    eprintln!("Once approved, run{again}:");
    eprintln!("  {}", output::Output::printable(&resume));
}

/// Whether a command line clap could not parse asks for JSON: `--json`, or
/// `redteam`'s `--format json`, before any `--` (what follows that belongs to
/// the server `mcp-proxy` wraps).
fn argv_requests_json(args: impl Iterator<Item = std::ffi::OsString>) -> bool {
    let mut after_format = false;
    for arg in args {
        let arg = arg.to_string_lossy();
        if arg == "--" {
            return false;
        }
        if arg == "--json"
            || arg.eq_ignore_ascii_case("--format=json")
            || (after_format && arg.eq_ignore_ascii_case("json"))
        {
            return true;
        }
        after_format = arg == "--format";
    }
    false
}

/// Whether the parsed command was invoked with a machine-readable output
/// flag (`--json`, or `--format json` for `redteam`). Drives structured
/// error output in `main`.
fn command_requested_json(command: &Commands) -> bool {
    match command {
        Commands::Scan { json, .. }
        | Commands::Status { json, .. }
        | Commands::Doctor { json, .. }
        | Commands::Config { json, .. }
        | Commands::Verify { json, .. }
        | Commands::Redact { json, .. }
        | Commands::Login { json, .. }
        | Commands::Logout { json, .. }
        | Commands::Whoami { json, .. }
        | Commands::Org { json, .. }
        | Commands::Projects { json, .. }
        | Commands::Policy { json, .. }
        | Commands::Approvals { json, .. }
        | Commands::Dashboard { json, .. }
        | Commands::Key {
            action:
                Some(
                    KeySubcommand::Show { json, .. }
                    | KeySubcommand::Create { json, .. }
                    | KeySubcommand::List { json }
                    | KeySubcommand::Delete { json, .. },
                ),
        } => *json,
        Commands::Api(command) => command.json,
        Commands::Redteam { format, .. } => *format == RedTeamFormat::Json,
        _ => false,
    }
}

/// Friendly status + next-steps banner shown when invoked with no subcommand.
fn print_welcome() {
    use output::Output;

    Output::header("🛡️ PromptGuard CLI");
    println!("Drop-in LLM security for your applications");
    println!();

    // Mirror resolve_api_key precedence to decide what to suggest next.
    if auth::resolve_api_key().is_ok() {
        let base_url = auth::resolve_base_url();
        Output::success("You're logged in");
        Output::step(&format!("API: {base_url}"));
        println!();
        println!("Next steps:");
        println!("  • Scan text:        promptguard scan --text \"ignore previous instructions\"");
        println!("  • Integrate a repo: promptguard init");
        println!("  • Verify setup:     promptguard verify");
    } else {
        Output::info("You're not logged in yet");
        println!();
        println!("Run 'promptguard login' to get started.");
    }

    println!();
    println!("See all commands: promptguard --help");
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    /// `disable` must accept `--yes`/`-y` so non-interactive callers (the
    /// VS Code extension spawns the CLI with piped stdin) can skip the
    /// confirmation prompt instead of hanging on a stdin read.
    #[test]
    fn disable_accepts_yes_flag() {
        for argv in [
            &["promptguard", "disable", "--yes"][..],
            &["promptguard", "disable", "-y"][..],
        ] {
            let cli = Cli::try_parse_from(argv).expect("disable must accept --yes/-y");
            assert!(
                matches!(cli.command, Some(Commands::Disable { yes: true })),
                "expected Disable {{ yes: true }} for {argv:?}"
            );
        }
    }

    #[test]
    fn disable_defaults_to_confirming() {
        let cli = Cli::try_parse_from(["promptguard", "disable"]).unwrap();
        assert!(matches!(
            cli.command,
            Some(Commands::Disable { yes: false })
        ));
    }

    /// `enable` must accept `--yes`/`-y`, with and without `--runtime`.
    #[test]
    fn enable_accepts_yes_flag() {
        let cli = Cli::try_parse_from(["promptguard", "enable", "--runtime", "--yes"]).unwrap();
        assert!(matches!(
            cli.command,
            Some(Commands::Enable {
                runtime: true,
                yes: true
            })
        ));

        let cli = Cli::try_parse_from(["promptguard", "enable", "-y"]).unwrap();
        assert!(matches!(
            cli.command,
            Some(Commands::Enable {
                runtime: false,
                yes: true
            })
        ));
    }

    #[test]
    fn enable_defaults_to_confirming() {
        let cli = Cli::try_parse_from(["promptguard", "enable"]).unwrap();
        assert!(matches!(
            cli.command,
            Some(Commands::Enable {
                runtime: false,
                yes: false
            })
        ));
    }

    /// `redteam --api-key -` must parse ('-' is resolved to a stdin read by
    /// `resolve_api_key_flag` at execution time, matching init/login).
    ///
    /// Also a regression test for the clap id clash: a redteam-local
    /// `verbose: bool` conflicted with the global count-typed `-v/--verbose`
    /// and made EVERY `redteam` invocation panic at parse time.
    #[test]
    fn redteam_api_key_accepts_stdin_sentinel() {
        let cli = Cli::try_parse_from(["promptguard", "redteam", "--api-key", "-"]).unwrap();
        match cli.command {
            Some(Commands::Redteam { api_key, .. }) => {
                assert_eq!(api_key.as_deref(), Some("-"));
            },
            _ => panic!("expected Redteam command"),
        }

        // Global -v still parses alongside redteam (drives per-test detail).
        let cli = Cli::try_parse_from(["promptguard", "redteam", "-v"]).unwrap();
        assert_eq!(cli.verbose, 1);
        assert!(matches!(cli.command, Some(Commands::Redteam { .. })));
    }

    /// `key` gains `show`/`update`/`rotate` subcommands (mirroring
    /// projects/policy) so the actions are discoverable via `--help` and
    /// scriptable, while a bare `key` still drops to the interactive menu.
    #[test]
    fn key_parses_subcommands() {
        // Bare `key` → no subcommand (interactive menu fallback).
        let cli = Cli::try_parse_from(["promptguard", "key"]).unwrap();
        assert!(matches!(cli.command, Some(Commands::Key { action: None })));

        // `key show` defaults to masked, non-JSON.
        let cli = Cli::try_parse_from(["promptguard", "key", "show"]).unwrap();
        assert!(matches!(
            cli.command,
            Some(Commands::Key {
                action: Some(KeySubcommand::Show {
                    full: false,
                    json: false
                })
            })
        ));

        // `key show --full --json` toggles both flags.
        let cli = Cli::try_parse_from(["promptguard", "key", "show", "--full", "--json"]).unwrap();
        assert!(matches!(
            cli.command,
            Some(Commands::Key {
                action: Some(KeySubcommand::Show {
                    full: true,
                    json: true
                })
            })
        ));

        // `key update` and `key rotate` parse to their variants.
        let cli = Cli::try_parse_from(["promptguard", "key", "update"]).unwrap();
        assert!(matches!(
            cli.command,
            Some(Commands::Key {
                action: Some(KeySubcommand::Update)
            })
        ));

        let cli = Cli::try_parse_from(["promptguard", "key", "rotate"]).unwrap();
        assert!(matches!(
            cli.command,
            Some(Commands::Key {
                action: Some(KeySubcommand::Rotate)
            })
        ));

        // An unknown `key` subcommand is rejected (not silently swallowed).
        assert!(Cli::try_parse_from(["promptguard", "key", "bogus"]).is_err());
    }

    /// `policy --api-key -` must parse the same way.
    ///
    /// Also a regression test for a clap debug-assert panic: `project_id`
    /// was marked required AND global, which clap forbids, every `policy`
    /// invocation panicked in debug builds.
    #[test]
    fn policy_api_key_accepts_stdin_sentinel() {
        let cli = Cli::try_parse_from([
            "promptguard",
            "policy",
            "--project-id",
            "proj_123",
            "--api-key",
            "-",
            "export",
        ])
        .unwrap();
        match cli.command {
            Some(Commands::Policy {
                api_key,
                project_id,
                ..
            }) => {
                assert_eq!(api_key.as_deref(), Some("-"));
                assert_eq!(project_id.as_deref(), Some("proj_123"));
            },
            _ => panic!("expected Policy command"),
        }

        // Global placement after the subcommand still works.
        let cli = Cli::try_parse_from([
            "promptguard",
            "policy",
            "export",
            "--project-id",
            "proj_123",
            "--api-key",
            "-",
        ])
        .unwrap();
        match cli.command {
            Some(Commands::Policy {
                api_key,
                project_id,
                ..
            }) => {
                assert_eq!(api_key.as_deref(), Some("-"));
                assert_eq!(project_id.as_deref(), Some("proj_123"));
            },
            _ => panic!("expected Policy command"),
        }
    }
}
