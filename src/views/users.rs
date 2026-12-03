//! Users view: user list with roles and group memberships, invite flow with
//! per-group access preview, and a guided group+grant creation flow that
//! edits the policy via targeted HuJSON splices with a diff and version guard.

use eframe::egui;

use crate::api::models::*;
use crate::policy::{self, analyze, hujson};
use crate::views::{App, Msg};

pub fn users_view(ui: &mut egui::Ui, app: &mut App) {
    egui::SidePanel::left("user_list").resizable(true).show_inside(ui, |ui| {
        egui::ScrollArea::vertical().show(ui, |ui| {
            for u in &app.users {
                let groups = groups_of(app, &u.login_name).join(", ");
                ui.label(format!(
                    "{} ({}) — role: {} — groups: {}",
                    u.display_name, u.login_name, u.role,
                    if groups.is_empty() { "none".to_string() } else { groups }
                ));
            }
        });
    });

    egui::CentralPanel::default().show_inside(ui, |ui| {
        egui::ScrollArea::vertical().show(ui, |ui| {
            invite_panel(ui, app);
            ui.separator();
            group_creation_panel(ui, app);
        });
    });
}

fn groups_of(app: &App, login: &str) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(p) = &app.policy {
        if let Ok(parsed) = policy::parse_policy(&p.text) {
            for (g, members) in &parsed.groups {
                if members.iter().any(|m| m == login) {
                    out.push(g.clone());
                }
            }
        }
    }
    out
}

fn invite_panel(ui: &mut egui::Ui, app: &mut App) {
    ui.heading("Invite a user");
    ui.horizontal(|ui| {
        ui.label("Email / login:");
        ui.text_edit_singleline(&mut app.invite_email);
        egui::ComboBox::from_id_salt("role")
            .selected_text(&app.invite_role)
            .show_ui(ui, |ui| {
                // Ordinary Member by default; admin roles kept out of the normal flow.
                ui.selectable_value(&mut app.invite_role, "Member".into(), "Member");
            });
    });

    ui.label("Groups to grant on join (preview below):");
    let groups: Vec<String> = app
        .policy
        .as_ref()
        .and_then(|p| policy::parse_policy(&p.text).ok())
        .map(|p| p.groups.iter().map(|(g, _)| g.clone()).collect())
        .unwrap_or_default();
    ui.horizontal_wrapped(|ui| {
        for g in &groups {
            let mut on = app.selected_groups.contains(g);
            if ui.checkbox(&mut on, g).changed() {
                if on {
                    app.selected_groups.push(g.clone());
                } else {
                    app.selected_groups.retain(|x| x != g);
                }
            }
        }
    });

    // Per-group preview: destinations, ports, matching devices right now.
    if let Some(p) = &app.policy.clone() {
        if let Ok(parsed) = policy::parse_policy(&p.text) {
            let devices: Vec<(String, Vec<String>)> = app
                .devices
                .iter()
                .map(|d| (d.name.clone(), d.tag_names()))
                .collect();
            egui::CollapsingHeader::new("Access preview for selected groups")
                .default_open(true)
                .show(ui, |ui| {
                    for g in &app.selected_groups {
                        let gp = analyze::group_preview(&parsed, g, &devices);
                        ui.label(format!("{g} (members: {})", gp.members.join(", ")));
                        if gp.members.is_empty() {
                            ui.label("  currently EMPTY — adding a person gives their devices this access.");
                        }
                        for (grant, dests) in &gp.grants {
                            for d in dests {
                                let kind = match d.kind {
                                    analyze::DestKind::Tag => "tag",
                                    analyze::DestKind::HostOrIp => "host/IP",
                                    analyze::DestKind::Autogroup => "autogroup",
                                    analyze::DestKind::Wildcard => "wildcard",
                                };
                                ui.label(format!(
                                    "  {} → {} [{}] ports={}{}",
                                    grant.location,
                                    d.host,
                                    kind,
                                    if d.ports.is_empty() { "all".into() } else { d.ports.join(",") },
                                    if d.unresolved { "  (needs manual review)" } else { "" }
                                ));
                            }
                        }
                        for (name, tag) in &gp.matching_devices {
                            ui.label(format!("  matches device {name} via tag:{tag} (at preview time)"));
                        }
                        for u in &gp.unresolved {
                            ui.label(format!("  unresolved: {u}"));
                        }
                        if gp.grants.is_empty() {
                            ui.label("  (no grants reference this group)");
                        }
                    }
                });
        }
    }

    if ui.button("Create invite").clicked() && !app.invite_email.is_empty() {
        let req = InviteRequest {
            email: app.invite_email.clone(),
            role: app.invite_role.clone(),
        };
        let api = app.api.clone();
        let tx = app.tx.clone();
        app.spawn(async move {
            let _ = tx.send(Msg::InviteCreated(api.create_invite(&req).await.map_err(|e| e.to_string())));
        });
    }
    if let Some(link) = &app.invite_link {
        ui.horizontal(|ui| {
            ui.label("Invite link (secret, shown once):");
            ui.code(link);
            if ui.button("Copy").clicked() {
                let _ = arboard::Clipboard::new().and_then(|mut c| c.set_text(link.clone()));
            }
        });
    }
    if !app.checklist.is_empty() {
        ui.label("Enrollment checklist:");
        for item in &app.checklist {
            ui.label(format!("  ☐ {item}"));
        }
        ui.label("After the invitee joins: Refresh, confirm their exact login name, then add it to the selected groups (below).");
    }
}

fn group_creation_panel(ui: &mut egui::Ui, app: &mut App) {
    ui.heading("Create a group + grant (guided)");
    ui.label(
        "If no existing group matches, create one and grant access to a device tag or to \
         specific server addresses on explicit ports. Future devices with the selected tag \
         will also match.",
    );
    ui.horizontal(|ui| {
        ui.label("Group name:");
        ui.text_edit_singleline(&mut app.new_group_name);
    });
    ui.horizontal(|ui| {
        ui.label("Destination (tag:… or host/IP):");
        ui.text_edit_singleline(&mut app.new_group_dst);
    });
    ui.horizontal(|ui| {
        ui.label("Ports (comma separated, e.g. 80,443):");
        ui.text_edit_singleline(&mut app.new_group_ports);
    });

    if ui.button("Preview policy edit").clicked() {
        if let Some(p) = &app.policy.clone() {
            match preview_policy_edit(p, app) {
                Ok((new_text, diff)) => {
                    app.pending_policy = Some((new_text, p.version.clone()));
                    app.policy_diff = Some(diff);
                    app.confirm_policy = false;
                }
                Err(e) => app.status = format!("cannot build edit: {e}"),
            }
        }
    }

    if let Some(diff) = &app.policy_diff {
        egui::CollapsingHeader::new("Exact diff before saving")
            .default_open(true)
            .show(ui, |ui| {
                egui::ScrollArea::vertical().max_height(300.0).show(ui, |ui| {
                    for line in diff {
                        if line.starts_with('+') {
                            ui.colored_label(egui::Color32::from_rgb(0, 140, 0), line);
                        } else if line.starts_with('-') {
                            ui.colored_label(egui::Color32::from_rgb(180, 0, 0), line);
                        } else {
                            ui.label(line);
                        }
                    }
                });
            });
        ui.horizontal(|ui| {
            ui.checkbox(&mut app.confirm_policy, "I reviewed the diff and confirm");
            if ui.add_enabled(app.confirm_policy, egui::Button::new("Validate & save")).clicked() {
                if let Some((text, version)) = app.pending_policy.clone() {
                    let api = app.api.clone();
                    let tx = app.tx.clone();
                    app.spawn(async move {
                        let v = api.validate_policy(&text).await.map_err(|e| e.to_string());
                        let _ = tx.send(Msg::PolicyValidated(v));
                        let r = api.put_policy(&text, &version).await.map_err(|e| e.to_string());
                        let _ = tx.send(Msg::PolicySaved(r));
                    });
                }
            }
        });
    }
}

/// Build the new policy text via targeted HuJSON edits: add the group with the
/// member, append the grant. Returns (new_text, diff lines).
fn preview_policy_edit(p: &PolicyDoc, app: &App) -> anyhow::Result<(String, Vec<String>)> {
    let group = app.new_group_name.trim().to_string();
    let dst = app.new_group_dst.trim().to_string();
    if group.is_empty() || dst.is_empty() {
        anyhow::bail!("group name and destination are required");
    }
    let group = if group.starts_with("group:") { group } else { format!("group:{group}") };
    let ports: Vec<u16> = app
        .new_group_ports
        .split(',')
        .filter_map(|s| s.trim().parse().ok())
        .collect();
    let grant = analyze::build_grant(&group, &dst, &ports);

    let root = hujson::parse(&p.text)?;
    // Create the group as an empty array if it doesn't exist yet; members are
    // added after the invitee joins and their identity is confirmed.
    let text1 = if hujson::get(&root, &[hujson::PathSeg::Key("groups".into()), hujson::PathSeg::Key(group.clone())]).is_none() {
        hujson::set(
            &p.text,
            &root,
            &[hujson::PathSeg::Key("groups".into()), hujson::PathSeg::Key(group.clone())],
            "[]",
        )?
    } else {
        p.text.clone()
    };
    let root2 = hujson::parse(&text1)?;
    let text2 = hujson::set(
        &text1,
        &root2,
        &[hujson::PathSeg::Key("acls".into()), hujson::PathSeg::Append],
        &grant,
    )?;
    let diff = hujson::diff_lines(&p.text, &text2);
    Ok((text2, diff))
}
