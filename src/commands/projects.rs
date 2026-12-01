use crate::api::PromptGuardClient;
use crate::auth::{load_credentials, resolve_session, save_credentials};
use crate::error::{PromptGuardError, Result};
use crate::output::Output;

pub enum ProjectsAction {
    List,
    Select { project_id: String },
}

pub struct ProjectsCommand {
    pub action: ProjectsAction,
    pub json: bool,
}

impl ProjectsCommand {
    pub fn execute(&self) -> Result<()> {
        match &self.action {
            ProjectsAction::List => self.list(),
            ProjectsAction::Select { project_id } => self.select(project_id),
        }
    }

    fn list(&self) -> Result<()> {
        let (api_key, base_url) = resolve_session()?;
        let client = PromptGuardClient::new(api_key, Some(base_url))?;

        let active_project = load_credentials()
            .ok()
            .flatten()
            .and_then(|c| c.active_project);

        let projects: serde_json::Value = client.get("/projects")?;

        if self.json {
            let result = serde_json::json!({
                "projects": projects,
                "active_project": active_project,
            });
            println!(
                "{}",
                serde_json::to_string_pretty(&result).unwrap_or_default()
            );
            return Ok(());
        }

        Output::header("Projects");

        if let Some(arr) = projects.as_array() {
            if arr.is_empty() {
                Output::info("No projects found. Create one at https://app.promptguard.co");
                return Ok(());
            }

            for project in arr {
                let id = project.get("id").and_then(|v| v.as_str()).unwrap_or("?");
                let name = project
                    .get("name")
                    .and_then(|v| v.as_str())
                    .unwrap_or("Unnamed");
                let marker = if active_project.as_deref() == Some(id) {
                    " (active)"
                } else {
                    ""
                };
                Output::step(&format!("{name} [{id}]{marker}"));
            }
        } else {
            Output::info("No projects found");
        }

        Ok(())
    }

    fn select(&self, project_id: &str) -> Result<()> {
        // Nothing is stored that was not already: a key from the environment is
        // used to ask and never written down.
        let mut creds = load_credentials()?.ok_or_else(|| {
            PromptGuardError::Config(
                "Run 'promptguard login' first: the active project is kept with your sign-in"
                    .to_string(),
            )
        })?;

        // A sign-in acts in the project its User approved, held by the server:
        // another here would be a label and nothing more.
        if let Some(sign_in) = creds.active_sign_in() {
            if sign_in.project.id != project_id {
                return Err(PromptGuardError::Config(format!(
                    "This sign-in acts in the project {} ({}). To act in another, run \
                     'promptguard login --org {} --project {project_id}'",
                    sign_in.project.name, sign_in.project.id, sign_in.organization.id
                )));
            }
        }

        let (api_key, base_url) = resolve_session()?;
        let projects: Vec<Project> =
            PromptGuardClient::new(api_key, Some(base_url))?.get("/projects")?;
        if !projects.iter().any(|p| p.id == project_id) {
            return Err(PromptGuardError::Config(format!(
                "No project of yours is '{project_id}'. See 'promptguard projects list'"
            )));
        }

        creds.active_project = Some(project_id.to_string());
        save_credentials(&creds)?;

        if self.json {
            let result = serde_json::json!({
                "active_project": project_id,
                "status": "selected",
            });
            println!(
                "{}",
                serde_json::to_string_pretty(&result).unwrap_or_default()
            );
        } else {
            Output::success(&format!("Active project set to: {project_id}"));
        }

        Ok(())
    }
}

#[derive(serde::Deserialize)]
struct Project {
    id: String,
}
