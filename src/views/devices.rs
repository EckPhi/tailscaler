//! Devices view: list with search/filters, tag editor with access preview,
//! unattended enrollment key flow, personal-device guidance.

use eframe::egui;

use crate::api::models::*;
use crate::policy::{self, analyze};
use crate::views::{App, Msg};

pub fn devices_view(ui: &mut egui::Ui, app: &mut App) {
    egui::SidePanel::left("device_list").resizable(true).show_inside(ui, |ui| {
        ui.horizontal(|ui| {
            ui.label("Search:");
            ui.text_edit_singleline(&mut app.search);
        });
        let tags = app.known_tags();
        egui::ComboBox::from_id_salt("tag_filter")
            .selected_text(&app.tag_filter)
            .show_ui(ui, |ui| {
                ui.selectable_value(&mut app.tag_filter, "All tags".into(), "All tags");
                for t in &tags {
                    ui.selectable_value(&mut app.tag_filter, t.clone(), t);
                }
            });
        egui::ComboBox::from_id_salt("status_filter")
            .selected_text(&app.status_filter)
            .show_ui(ui, |ui| {
                for s in ["All", "Online", "Tagged", "Untagged", "Expiring"] {
                    ui.selectable_value(&mut app.status_filter, s.into(), s);
                }
            });
        ui.separator();
        egui::ScrollArea::vertical().show(ui, |ui| {
            for d in filtered(app) {
                let label = format!(
                    "{}  [{}]  {}",
                    d.name,
                    if d.tag_names().is_empty() {
                        "no tags".to_string()
                    } else {
                        d.tag_names().join(",")
                    },
                    d.addresses.first().cloned().unwrap_or_default()
                );
                if ui
                    .selectable_label(app.selected_device.as_deref() == Some(d.id.as_str()), label)
                    .clicked()
                {
                    app.selected_device = Some(d.id.clone());
                    app.edited_tags = d.tag_names();
                    app.confirm_apply = false;
                }
            }
        });
    });

    egui::CentralPanel::default().show_inside(ui, |ui| {
        egui::ScrollArea::vertical().show(ui, |ui| {
            let Some(id) = app.selected_device.clone() else {
                ui.label("Select a device on the left.");
                enroll_panel(ui, app);
                return;
            };
            let Some(dev) = app.devices.iter().find(|d| d.id == id).cloned() else {
                ui.label("Device vanished; refresh.");
                return;
            };
            device_detail(ui, app, &dev);
            ui.separator();
            enroll_panel(ui, app);
        });
    });
}

fn filtered(app: &App) -> Vec<Device> {
    let now = "2026-06-01T00:00:00Z";
    app.devices
        .iter()
        .filter(|d| {
            let q = app.search.to_lowercase();
            let matches_search = q.is_empty()
                || d.name.to_lowercase().contains(&q)
                || d.hostname.to_lowercase().contains(&q)
                || d.addresses.iter().any(|a| a.contains(&q));
            let matches_tag = app.tag_filter == "All tags"
                || d.tag_names().iter().any(|t| t == &app.tag_filter);
            let matches_status = match app.status_filter.as_str() {
                "Online" => d.online == Some(true),
                "Tagged" => !d.tags.is_empty(),
                "Untagged" => d.tags.is_empty(),
                "Expiring" => d.is_expired(now),
                _ => true,
            };
            matches_search && matches_tag && matches_status
        })
        .cloned()
        .collect()
}

fn device_detail(ui: &mut egui::Ui, app: &mut App, dev: &Device) {
    ui.heading(&dev.name);
    ui.label(format!("OS: {}   addresses: {}", dev.os, dev.addresses.join(", ")));
    ui.label(format!(
        "owner: {}   expires: {}   key expiry disabled: {}",
        dev.user_id.clone().unwrap_or_else(|| "(tag-owned)".into()),
        dev.expires.clone().unwrap_or_else(|| "none".into()),
        dev.key_expiry_disabled
    ));

    if dev.user_id.is_some() {
        ui.label(
            "Personal device: access that depends on the *user identity* (groups, autogroup:member) \
             follows the owner, not this device's address. Tagging it changes its policy identity — \
             see the preview below before applying.",
        );
    }

    ui.separator();
    ui.label("Tags (select the final set):");
    let known = app.known_tags();
    let mut all: Vec<String> = known.clone();
    for t in &app.edited_tags {
        if !all.contains(t) {
            all.push(t.clone());
        }
    }
    all.sort();
    egui::Grid::new("tag_grid").show(ui, |ui| {
        for t in &all {
            let mut on = app.edited_tags.contains(t);
            if ui.checkbox(&mut on, t).changed() {
                if on {
                    app.edited_tags.push(t.clone());
                } else {
                    app.edited_tags.retain(|x| x != t);
                }
            }
        }
    });

    // Preview of additions / removals with policy impact.
    if let Some(policy) = app.policy.clone() {
        if let Ok(parsed) = policy::parse_policy(&policy.text) {
            let current: Vec<String> = dev.tag_names();
            let added: Vec<String> = app
                .edited_tags
                .iter()
                .filter(|t| !current.contains(t))
                .cloned()
                .collect();
            let removed: Vec<String> = current
                .iter()
                .filter(|t| !app.edited_tags.contains(t))
                .cloned()
                .collect();
            let preview = analyze::preview_tag_change(&parsed, &added, &removed);
            egui::CollapsingHeader::new("Access preview for tag changes")
                .default_open(true)
                .show(ui, |ui| {
                    for (tag, impact) in &preview.added {
                        ui.label(format!("+ tag:{tag} — access this device GAINS:"));
                        impact_block(ui, impact);
                    }
                    for (tag, impact) in &preview.removed {
                        ui.label(format!("− tag:{tag} — access this device LOSES:"));
                        impact_block(ui, impact);
                    }
                    // User-identity based access that a tagging change can affect.
                    if dev.user_id.is_some() {
                        ui.label("User-based access on this device (identity, not tags):");
                        ui.label("grants with src = owner / owner's groups / autogroup:member still apply to the owner's other devices; this device's tag identity changes.");
                    }
                });
        }
    }

    ui.horizontal(|ui| {
        ui.checkbox(&mut app.confirm_apply, "I reviewed the preview and confirm the tag change");
        let changed = {
            let mut a = dev.tag_names();
            let mut b = app.edited_tags.clone();
            a.sort();
            b.sort();
            a != b
        };
        if ui.add_enabled(app.confirm_apply && changed, egui::Button::new("Apply tags")).clicked() {
            let api = app.api.clone();
            let tx = app.tx.clone();
            let id = dev.id.clone();
            let tags: Vec<String> = app.edited_tags.iter().map(|t| format!("tag:{t}")).collect();
            app.spawn(async move {
                let r = api.set_device_tags(&id, tags).await.map_err(|e| e.to_string());
                let _ = tx.send(Msg::TagsApplied(r));
            });
        }
    });
}

fn impact_block(ui: &mut egui::Ui, impact: &analyze::TagImpact) {
    for g in &impact.inbound {
        ui.label(format!("  inbound  {} src={:?} dst={:?}", g.location, g.src, g.dst));
    }
    for g in &impact.outbound {
        ui.label(format!("  outbound {} src={:?} dst={:?}", g.location, g.src, g.dst));
    }
    for s in &impact.ssh {
        ui.label(format!("  ssh      {} src={:?} dst={:?} users={:?}", s.location, s.src, s.dst, s.users));
    }
    if impact.inbound.is_empty() && impact.outbound.is_empty() && impact.ssh.is_empty() {
        ui.label("  (no policy references found for this tag)");
    }
}

fn enroll_panel(ui: &mut egui::Ui, app: &mut App) {
    ui.separator();
    ui.heading("Enroll a new unattended server");
    ui.label("Choose existing tags; a short-lived, single-use key is created. The key is shown once and never stored.");
    let known = app.known_tags();
    ui.horizontal_wrapped(|ui| {
        for t in &known {
            let mut on = app.enroll_tags.contains(t);
            if ui.checkbox(&mut on, t).changed() {
                if on {
                    app.enroll_tags.push(t.clone());
                } else {
                    app.enroll_tags.retain(|x| x != t);
                }
            }
        }
    });
    ui.horizontal(|ui| {
        ui.label("TTL (seconds):");
        ui.add(egui::DragValue::new(&mut app.enroll_ttl_secs).range(60..=86400));
        if ui.button("Create single-use key").clicked() {
            let req = KeyRequest {
                capabilities: KeyCapabilities {
                    devices: DeviceCreateCapability {
                        create: DeviceCreate {
                            reusable: false, // single-use
                            ephemeral: Some(true),
                            preauthorized: Some(true),
                            tags: app.enroll_tags.iter().map(|t| format!("tag:{t}")).collect(),
                        },
                    },
                },
                description: Some("tailscaler enrollment".into()),
                expiry_seconds: Some(app.enroll_ttl_secs),
            };
            let api = app.api.clone();
            let tx = app.tx.clone();
            let tags = app.enroll_tags.clone();
            app.spawn(async move {
                let r = api.create_key(&req).await.map(|k| (k, tags)).map_err(|e| e.to_string());
                let _ = tx.send(Msg::KeyCreated(r));
            });
        }
    });
    if let Some(cmd) = &app.enroll_command {
        ui.horizontal(|ui| {
            ui.label("CLI command:");
            ui.code(cmd);
            if ui.button("Copy").clicked() {
                let _ = arboard::Clipboard::new().and_then(|mut c| c.set_text(cmd.clone()));
            }
        });
    }
    ui.separator();
    ui.label(
        "Personal device? Have the intended user run `tailscale up` and sign in under their own \
         identity — permissions tied to the user (groups, autogroup:member) depend on that \
         identity, not on a particular device address.",
    );
}
