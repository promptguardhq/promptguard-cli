//! `promptguard org`: which of this machine's CLI sign-ins is in use.
//!
//! A sign-in acts in the one Organization its User approved, held by the
//! server. So `use` picks between sign-ins; it never points one at another
//! Organization, and one this machine does not hold takes a `login`.

use crate::auth::{load_credentials, save_credentials};
use crate::error::{PromptGuardError, Result};
use crate::output::Output;

pub enum OrgAction {
    List,
    Use { organization: String },
}

pub struct OrgCommand {
    pub action: OrgAction,
    pub json: bool,
}

impl OrgCommand {
    pub fn execute(&self) -> Result<()> {
        match &self.action {
            OrgAction::List => self.list(),
            OrgAction::Use { organization } => self.switch(organization),
        }
    }

    fn list(&self) -> Result<()> {
        let creds = load_credentials()?;
        let sign_ins = creds.as_ref().map_or(&[][..], |c| &c.sign_ins);
        let active = creds.as_ref().and_then(|c| c.active_sign_in());
        let is_active = |organization: &str, project: &str| {
            active.is_some_and(|a| a.organization.id == organization && a.project.id == project)
        };
        if self.json {
            let listed: Vec<_> = sign_ins
                .iter()
                .map(|s| {
                    serde_json::json!({
                        "organization": s.organization,
                        "project": s.project,
                        "expires_at": s.expires_at,
                        "base_url": s.base_url,
                        "active": is_active(&s.organization.id, &s.project.id),
                    })
                })
                .collect();
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({ "sign_ins": listed }))?
            );
            return Ok(());
        }
        Output::header("Signed in to");
        if sign_ins.is_empty() {
            Output::info("No organization. Run 'promptguard login'.");
        }
        for s in sign_ins {
            let marker = if is_active(&s.organization.id, &s.project.id) {
                " (in use)"
            } else {
                ""
            };
            Output::step(&format!(
                "{} [{}], project {} [{}]{marker}",
                s.organization.name, s.organization.id, s.project.name, s.project.id
            ));
        }
        Ok(())
    }

    fn switch(&self, organization: &str) -> Result<()> {
        let mut creds = load_credentials()?.ok_or(PromptGuardError::NoCredentials)?;
        let mut matches = creds.sign_ins.iter().filter(|s| {
            s.organization.id == organization
                || s.organization.name.eq_ignore_ascii_case(organization)
        });
        let sign_in = match (matches.next().cloned(), matches.next()) {
            (Some(sign_in), None) => sign_in,
            (None, _) => {
                return Err(PromptGuardError::Config(format!(
                    "This machine is not signed in to '{organization}'. Run \
                     'promptguard login --org \"{organization}\"'"
                )))
            },
            (Some(_), Some(_)) => {
                return Err(PromptGuardError::Config(format!(
                    "More than one organization is named '{organization}'. Use its id, from \
                     'promptguard org list'"
                )))
            },
        };
        creds.activate(&sign_in);
        save_credentials(&creds)?;
        if self.json {
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "status": "selected",
                    "organization": sign_in.organization,
                    "project": sign_in.project,
                }))?
            );
        } else {
            Output::success(&format!(
                "Using {} ({}), project {} ({})",
                sign_in.organization.name,
                sign_in.organization.id,
                sign_in.project.name,
                sign_in.project.id
            ));
        }
        Ok(())
    }
}
