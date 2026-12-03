//! Dashboard view: a graphical network of all devices and the connections the
//! policy allows between them. Node details (IP, name, gateway/subnet role)
//! appear in the side panel when a node is selected.

use std::collections::HashMap;

use eframe::egui;

use crate::graph::{build_graph, EdgeEndpoint, EdgeKind, Graph};
use crate::policy::parse_policy;
use crate::views::App;

const NOW: &str = "2026-06-01T00:00:00Z";

pub fn dashboard_view(ui: &mut egui::Ui, app: &mut App) {
    let graph: Option<Graph> = app.policy.as_ref().and_then(|p| {
        parse_policy(&p.text).ok().map(|parsed| {
            build_graph(&parsed, &app.devices, &app.users, &app.routes, NOW)
        })
    });

    egui::SidePanel::right("node_details")
        .resizable(true)
        .default_width(300.0)
        .show_inside(ui, |ui| {
            details_panel(ui, app, &graph);
        });

    egui::CentralPanel::default().show_inside(ui, |ui| {
        let Some(graph) = graph else {
            ui.label("Policy not loaded yet — press Refresh.");
            return;
        };
        ui.horizontal(|ui| {
            ui.label(format!(
                "{} devices, {} allowed connections",
                graph.nodes.len(),
                graph.edges.len()
            ));
            if !graph.unresolved.is_empty() {
                ui.colored_label(
                    egui::Color32::from_rgb(200, 120, 0),
                    format!("{} selectors need manual review", graph.unresolved.len()),
                );
            }
        });
        canvas(ui, app, &graph);
    });
}

fn node_color(app: &App, node: &crate::graph::GraphNode) -> egui::Color32 {
    let _ = app;
    if node.expired {
        egui::Color32::from_rgb(150, 150, 150)
    } else if node.tags.iter().any(|t| t == "fileserver") {
        egui::Color32::from_rgb(70, 130, 230)
    } else if !node.tags.is_empty() {
        egui::Color32::from_rgb(60, 170, 110)
    } else {
        egui::Color32::from_rgb(120, 120, 190)
    }
}

fn canvas(ui: &mut egui::Ui, app: &mut App, graph: &Graph) {
    let (rect, response) = ui.allocate_exact_size(
        egui::vec2(ui.available_width(), ui.available_height() - 4.0),
        egui::Sense::click(),
    );
    ui.painter().rect_filled(rect, 4.0, egui::Color32::from_rgb(24, 26, 32));

    let cx = rect.center().x;
    let cy = rect.center().y;
    let radius = (rect.width().min(rect.height()) * 0.36).max(60.0);
    let node_r = 24.0_f32;

    // Position devices on a circle; external endpoints on an outer ring.
    let mut pos: HashMap<String, egui::Pos2> = HashMap::new();
    let n = graph.nodes.len().max(1);
    for (i, node) in graph.nodes.iter().enumerate() {
        let a = (i as f32) * std::f32::consts::TAU / (n as f32);
        pos.insert(
            node.device_id.clone(),
            egui::pos2(cx + radius * a.cos(), cy + radius * a.sin()),
        );
    }
    let ext_count = graph
        .edges
        .iter()
        .filter_map(|e| match &e.to {
            EdgeEndpoint::External(h) => Some(h.clone()),
            _ => None,
        })
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .collect::<Vec<_>>();
    let outer = radius + 70.0;
    let m = ext_count.len().max(1);
    for (i, host) in ext_count.iter().enumerate() {
        let a = (i as f32) * std::f32::consts::TAU / (m as f32) + 0.3;
        pos.insert(
            format!("ext:{host}"),
            egui::pos2(cx + outer * a.cos(), cy + outer * a.sin()),
        );
    }

    let painter = ui.painter();

    // Edges first (under nodes).
    for edge in &graph.edges {
        let (Some(from), Some(to)) = (
            match &edge.from {
                EdgeEndpoint::Device(id) => pos.get(id),
                EdgeEndpoint::External(h) => pos.get(&format!("ext:{h}")),
            },
            match &edge.to {
                EdgeEndpoint::Device(id) => pos.get(id),
                EdgeEndpoint::External(h) => pos.get(&format!("ext:{h}")),
            },
        ) else {
            continue;
        };
        let color = match edge.kind {
            EdgeKind::Grant => egui::Color32::from_rgba_unmultiplied(90, 160, 255, 140),
            EdgeKind::Ssh => egui::Color32::from_rgba_unmultiplied(255, 200, 80, 160),
        };
        painter.line_segment([*from, *to], egui::Stroke::new(1.5_f32, color));
        let mid = egui::pos2((from.x + to.x) / 2.0, (from.y + to.y) / 2.0);
        painter.text(
            mid + egui::vec2(4.0, -6.0),
            egui::Align2::LEFT_TOP,
            &edge.label,
            egui::FontId::proportional(10.0),
            egui::Color32::from_rgb(180, 190, 210),
        );
    }

    // Nodes.
    for node in &graph.nodes {
        let Some(p) = pos.get(&node.device_id) else { continue };
        let selected = app.selected_node.as_deref() == Some(node.device_id.as_str());
        let color = node_color(app, node);
        painter.circle_filled(*p, node_r, color);
        if !node.advertised_routes.is_empty() {
            // Subnet router / gateway: outer ring.
            painter.circle_stroke(*p, node_r + 5.0, egui::Stroke::new(2.5_f32, egui::Color32::WHITE));
        }
        if selected {
            painter.circle_stroke(*p, node_r + 9.0, egui::Stroke::new(2.0_f32, egui::Color32::YELLOW));
        }
        painter.text(
            *p + egui::vec2(0.0, node_r + 12.0),
            egui::Align2::CENTER_TOP,
            &node.name,
            egui::FontId::proportional(11.0),
            egui::Color32::WHITE,
        );
    }
    for host in &ext_count {
        if let Some(p) = pos.get(&format!("ext:{host}")) {
            painter.rect_filled(
                egui::Rect::from_center_size(*p, egui::vec2(14.0, 14.0)),
                3.0,
                egui::Color32::from_rgb(120, 120, 120),
            );
            painter.text(
                *p + egui::vec2(0.0, 14.0),
                egui::Align2::CENTER_TOP,
                host,
                egui::FontId::proportional(10.0),
                egui::Color32::from_rgb(200, 200, 200),
            );
        }
    }

    if response.clicked() {
        let m = response.interact_pointer_pos().unwrap_or(rect.center());
        let mut best: Option<(&str, f32)> = None;
        for node in &graph.nodes {
            if let Some(p) = pos.get(&node.device_id) {
                let d = p.distance(m);
                if d < node_r + 8.0 && best.map(|(_, bd)| d < bd).unwrap_or(true) {
                    best = Some((&node.device_id, d));
                }
            }
        }
        app.selected_node = best.map(|(id, _)| id.to_string());
    }
}

fn details_panel(ui: &mut egui::Ui, app: &App, graph: &Option<Graph>) {
    ui.heading("Device details");
    let Some(graph) = graph else { return };
    let Some(id) = &app.selected_node else {
        ui.label("Click a node in the network to see its details.");
        ui.separator();
        legend(ui);
        return;
    };
    let Some(node) = graph.nodes.iter().find(|n| &n.device_id == id) else {
        return;
    };
    ui.label(format!("Name: {}", node.name));
    ui.label(format!("Tailscale IPs: {}", node.addresses.join(", ")));
    ui.label(format!(
        "Identity: {}",
        node.owner_login.clone().unwrap_or_else(|| {
            if node.tags.is_empty() {
                "(none)".into()
            } else {
                format!("tags {}", node.tags.join(", "))
            }
        })
    ));
    ui.label(format!("Tags: {}", if node.tags.is_empty() { "none".into() } else { node.tags.join(", ") }));
    if node.expired {
        ui.colored_label(egui::Color32::RED, "key expired");
    }
    ui.separator();
    if node.advertised_routes.is_empty() {
        ui.label("Gateway / subnet access: not a subnet router");
    } else {
        ui.label("Gateway (subnet router):");
        for r in &node.advertised_routes {
            let approved = node.approved_routes.contains(r);
            ui.label(format!(
                "  advertises {r} ({})",
                if approved { "approved" } else { "not approved" }
            ));
        }
        ui.label("Note: the tag selects this router's own Tailscale endpoint; LAN destinations behind it use the approved routes above.");
    }
    ui.separator();
    ui.label("Allowed connections (from policy):");
    for edge in &graph.edges {
        let involves = |e: &EdgeEndpoint| matches!(e, EdgeEndpoint::Device(d) if d == id);
        if involves(&edge.from) {
            ui.label(format!("  → {:?}  [{}]", edge.to, edge.label));
        }
        if involves(&edge.to) {
            ui.label(format!("  ← {:?}  [{}]", edge.from, edge.label));
        }
    }
    ui.separator();
    legend(ui);
}

fn legend(ui: &mut egui::Ui) {
    ui.label("Legend:");
    ui.label("• blue = fileserver tag, green = other tags, purple = user-owned, gray = expired");
    ui.label("• white ring = subnet router (gateway), square = external host/subnet");
    ui.label("• blue line = grant, orange line = SSH rule");
}
