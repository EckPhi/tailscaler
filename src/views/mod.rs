//! egui/eframe UI. Two main views: Devices and Users. All network work runs
//! on the Tokio runtime; results come back over a channel and are polled in
//! `update()`.

pub mod dashboard;
pub mod devices;
pub mod users;

use std::collections::HashMap;
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::Arc;

use eframe::egui;

use crate::api::models::*;
use crate::api::TailscaleApi;

#[derive(Debug)]
pub enum Msg {
    Devices(Result<Vec<Device>, String>),
    Routes(String, Result<Routes, String>),
    Users(Result<Vec<User>, String>),
    Policy(Result<PolicyDoc, String>),
    TagsApplied(Result<Device, String>),
    KeyCreated(Result<(Key, Vec<String>), String>),
    InviteCreated(Result<Invite, String>),
    PolicyValidated(Result<Vec<String>, String>),
    PolicySaved(Result<(), String>),
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum View {
    Dashboard,
    Devices,
    Users,
}

pub struct App {
    pub api: Arc<dyn TailscaleApi>,
    pub runtime: tokio::runtime::Handle,
    pub tx: Sender<Msg>,
    rx: Receiver<Msg>,

    pub view: View,
    pub demo_mode: bool,

    pub devices: Vec<Device>,
    pub users: Vec<User>,
    pub policy: Option<PolicyDoc>,
    /// Per-device routing roles (subnet router / gateway info).
    pub routes: HashMap<String, Routes>,
    pub selected_node: Option<String>,

    // Devices view state
    pub search: String,
    pub tag_filter: String,
    pub status_filter: String,
    pub selected_device: Option<String>,
    pub edited_tags: Vec<String>,
    pub confirm_apply: bool,

    // Enrollment state (key material lives only here, in memory)
    pub enroll_tags: Vec<String>,
    pub enroll_ttl_secs: u32,
    pub enroll_command: Option<String>,

    // Users view state
    pub invite_email: String,
    pub invite_role: String,
    pub selected_groups: Vec<String>,
    pub invite_link: Option<String>,
    pub checklist: Vec<String>,
    pub new_group_name: String,
    pub new_group_dst: String,
    pub new_group_ports: String,
    pub policy_diff: Option<Vec<String>>,
    pub confirm_policy: bool,
    pub pending_policy: Option<(String, String)>, // (new text, version)

    pub status: String,
}

impl App {
    pub fn new(api: Arc<dyn TailscaleApi>, runtime: tokio::runtime::Handle, demo_mode: bool) -> Self {
        let (tx, rx) = channel();
        let mut app = Self {
            api,
            runtime,
            tx,
            rx,
            view: View::Dashboard,
            demo_mode,
            devices: Vec::new(),
            users: Vec::new(),
            policy: None,
            routes: HashMap::new(),
            selected_node: None,
            search: String::new(),
            tag_filter: "All tags".into(),
            status_filter: "All".into(),
            selected_device: None,
            edited_tags: Vec::new(),
            confirm_apply: false,
            enroll_tags: Vec::new(),
            enroll_ttl_secs: 3600,
            enroll_command: None,
            invite_email: String::new(),
            invite_role: "Member".into(),
            selected_groups: Vec::new(),
            invite_link: None,
            checklist: Vec::new(),
            new_group_name: String::new(),
            new_group_dst: String::new(),
            new_group_ports: "80,443".into(),
            policy_diff: None,
            confirm_policy: false,
            pending_policy: None,
            status: String::new(),
        };
        app.refresh_all();
        app
    }

    pub fn spawn<F>(&self, fut: F)
    where
        F: std::future::Future<Output = ()> + Send + 'static,
    {
        self.runtime.spawn(fut);
    }

    pub fn refresh_all(&mut self) {
        self.refresh_devices();
        self.refresh_users();
        self.refresh_policy();
    }

    pub fn refresh_devices(&self) {
        let api = self.api.clone();
        let tx = self.tx.clone();
        self.spawn(async move {
            let _ = tx.send(Msg::Devices(api.list_devices().await.map_err(|e| e.to_string())));
        });
    }

    pub fn refresh_users(&self) {
        let api = self.api.clone();
        let tx = self.tx.clone();
        self.spawn(async move {
            let _ = tx.send(Msg::Users(api.list_users().await.map_err(|e| e.to_string())));
        });
    }

    pub fn refresh_policy(&self) {
        let api = self.api.clone();
        let tx = self.tx.clone();
        self.spawn(async move {
            let _ = tx.send(Msg::Policy(api.get_policy().await.map_err(|e| e.to_string())));
        });
    }

    pub fn poll(&mut self) {
        while let Ok(msg) = self.rx.try_recv() {
            match msg {
                Msg::Devices(Ok(d)) => {
                    // Fetch routing roles (subnet/gateway) for each device.
                    for dev in &d {
                        let api = self.api.clone();
                        let tx = self.tx.clone();
                        let id = dev.id.clone();
                        self.spawn(async move {
                            let _ = tx.send(Msg::Routes(
                                id.clone(),
                                api.device_routes(&id).await.map_err(|e| e.to_string()),
                            ));
                        });
                    }
                    self.devices = d;
                    self.status = format!("{} devices loaded", self.devices.len());
                }
                Msg::Devices(Err(e)) => self.status = format!("devices error: {e}"),
                Msg::Routes(id, Ok(r)) => {
                    self.routes.insert(id, r);
                }
                Msg::Routes(_, Err(e)) => self.status = format!("routes error: {e}"),
                Msg::Users(Ok(u)) => {
                    self.users = u;
                    self.status = format!("{} users loaded", self.users.len());
                }
                Msg::Users(Err(e)) => self.status = format!("users error: {e}"),
                Msg::Policy(Ok(p)) => self.policy = Some(p),
                Msg::Policy(Err(e)) => self.status = format!("policy error: {e}"),
                Msg::TagsApplied(Ok(d)) => {
                    self.status = format!("tags applied to {}; read-back OK", d.name);
                    self.confirm_apply = false;
                    self.refresh_devices();
                }
                Msg::TagsApplied(Err(e)) => self.status = format!("tag apply failed: {e}"),
                Msg::KeyCreated(Ok((k, tags))) => {
                    self.enroll_command = Some(format!(
                        "sudo tailscale up --authkey={} --advertise-tags={}",
                        k.key,
                        tags.join(",")
                    ));
                    self.status = "single-use enrollment key created (in memory only)".into();
                }
                Msg::KeyCreated(Err(e)) => self.status = format!("key creation failed: {e}"),
                Msg::InviteCreated(Ok(inv)) => {
                    self.invite_link = inv.invite_link.clone();
                    self.checklist = vec![
                        "Send the invite link to the invitee".into(),
                        "Invitee signs in with their identity provider".into(),
                        "Refresh the user list after they join".into(),
                        "Confirm their exact login name before adding to groups".into(),
                    ];
                    self.status = format!("invite created for {}", inv.email);
                }
                Msg::InviteCreated(Err(e)) => self.status = format!("invite failed: {e}"),
                Msg::PolicyValidated(Ok(msgs)) => {
                    self.status = if msgs.is_empty() {
                        "policy validates".into()
                    } else {
                        format!("policy validation: {}", msgs.join("; "))
                    };
                }
                Msg::PolicyValidated(Err(e)) => self.status = format!("validate failed: {e}"),
                Msg::PolicySaved(Ok(())) => {
                    self.status = "policy saved and verified by read-back".into();
                    self.pending_policy = None;
                    self.policy_diff = None;
                    self.confirm_policy = false;
                    self.refresh_policy();
                }
                Msg::PolicySaved(Err(e)) => self.status = format!("policy save failed: {e}"),
            }
        }
    }

    /// All tags known from devices (bare names, e.g. "server").
    pub fn known_tags(&self) -> Vec<String> {
        let mut tags: Vec<String> = self
            .devices
            .iter()
            .flat_map(|d| d.tag_names())
            .collect();
        tags.sort();
        tags.dedup();
        tags
    }

    pub fn policy_text(&self) -> String {
        self.policy.as_ref().map(|p| p.text.clone()).unwrap_or_default()
    }
}

impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.poll();

        egui::TopBottomPanel::top("top").show(ctx, |ui| {
            ui.horizontal(|ui| {
                ui.heading(format!("TailScaler {}", env!("TAILSCALER_VERSION")));
                ui.label(if self.demo_mode { "DEMO MODE (local fixtures)" } else { "live tailnet" });
                ui.separator();
                if ui.selectable_label(self.view == View::Dashboard, "Dashboard").clicked() {
                    self.view = View::Dashboard;
                }
                if ui.selectable_label(self.view == View::Devices, "Devices").clicked() {
                    self.view = View::Devices;
                }
                if ui.selectable_label(self.view == View::Users, "Users").clicked() {
                    self.view = View::Users;
                }
                ui.separator();
                if ui.button("Refresh").clicked() {
                    self.refresh_all();
                }
                ui.separator();
                ui.label(&self.status);
            });
        });

        egui::CentralPanel::default().show(ctx, |ui| match self.view {
            View::Dashboard => dashboard::dashboard_view(ui, self),
            View::Devices => devices::devices_view(ui, self),
            View::Users => users::users_view(ui, self),
        });
    }
}
