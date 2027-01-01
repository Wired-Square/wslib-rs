use super::transports::BATTERY;
use super::*;

const KIND: &str = "kind = \"inverter\"\n";

fn of_kind(kind: &str) -> String {
    hybrid(&[(KIND, &format!("kind = \"{kind}\"\n"))])
}

fn takes(name: &str) -> (Vec<String>, Vec<String>) {
    let kind = KINDS.iter().find(|k| k.name.as_str() == name).unwrap();
    (
        kind.commands.iter().map(|c| c.to_string()).collect(),
        kind.capabilities.iter().map(|c| c.to_string()).collect(),
    )
}

#[test]
fn each_kind_takes_its_commands_and_capabilities() {
    let all: (Vec<_>, Vec<_>) = (
        COMMANDS.iter().map(|c| c.name.to_string()).collect(),
        CAPABILITIES.iter().map(|c| c.name.to_string()).collect(),
    );
    assert_eq!((all.0.len(), all.1.len()), (7, 5));
    assert_eq!(takes("inverter"), all);
    let battery = [
        "charge",
        "discharge",
        "self_consume",
        "charge_only",
        "preserve",
    ];
    let limits = ["max_charge", "max_discharge"];
    let battery = (
        battery.map(String::from).to_vec(),
        limits.map(String::from).to_vec(),
    );
    assert_eq!(takes("hv_battery"), battery);
    assert_eq!(takes("meter"), (vec![], vec![]));
}

#[test]
fn a_kind_that_is_not_known_is_a_note_and_takes_everything() {
    for kind in ["heat pump", "Inverter", "battery"] {
        let text = of_kind(kind);
        assert_eq!(validate(&text), []);
        let notes = notes(&text);
        assert_eq!(
            fields(&notes),
            [
                "node.product.device.kind",
                "node.product.device.command.discharge"
            ],
            "{kind}"
        );
        assert!(notes[0].message.contains("Not a known kind"));
        assert_eq!(device(&text).kind.as_deref(), Some(kind));
    }
    let absent = hybrid(&[(KIND, "")]);
    assert_eq!(
        fields(&notes(&absent)),
        ["node.product.device.command.discharge"]
    );
}

#[test]
fn what_the_kind_does_not_take_is_a_note_and_no_finding() {
    let text = of_kind("meter");
    assert_eq!(validate(&text), []);
    assert_eq!(
        fields(&notes(&text)),
        [
            "node.product.device.command.charge",
            "node.product.device.command.self_consume",
            "node.product.device.capability.rated",
            "node.product.device.capability.max_charge",
            "node.product.device.capability.max_discharge",
        ]
    );
    let limited = of_kind("hv_battery").replace(
        "[node.product.device.limits]",
        "[node.product.device.command.limit_solar]\nstep = []\n[node.product.device.limits]",
    );
    assert_eq!(
        fields(&notes(&limited)),
        [
            "node.product.device.command.discharge",
            "node.product.device.command.limit_solar",
            "node.product.device.capability.rated",
        ]
    );
}

#[test]
fn a_command_not_filled_in_yet_is_noted_only_where_the_kind_takes_it() {
    let noted = |kind: &str| {
        let notes = notes(&format!(
            "[node.product.device]\n{kind}[node.product.device.battery]"
        ));
        let commands = notes
            .iter()
            .filter(|n| n.field.starts_with("node.product.device.command"));
        commands.count()
    };
    assert_eq!(noted("kind = \"meter\"\n"), 0);
    for kind in ["", "kind = \"other\"\n", "kind = \"hv_battery\"\n", KIND] {
        assert_eq!(noted(kind), 3, "{kind}");
    }
}

#[test]
fn no_kind_needs_a_meter() {
    for kind in KINDS {
        let text = format!(
            "[meta]\nname = \"x\"\n[node.product.device]\nkind = \"{}\"\n",
            kind.name
        );
        assert_eq!(validate(&text), []);
        assert_eq!(notes(&text), []);
    }
}

#[test]
fn a_command_over_can_is_a_finding_whatever_the_kind_takes() {
    for kind in ["hv_battery", "meter"] {
        let text = edited(
            BATTERY,
            &[("kind = \"hv_battery\"", &format!("kind = \"{kind}\""))],
        );
        let noted = notes(&text);
        let text = format!(
            "{text}\n[node.product.device.command.charge]\n\
             step = [{{ frame = \"0x505\", write = [{{ signal = \"Voltage\", value = 1 }}] }}]\n"
        );
        one_finding(
            &text,
            "node.product.device.command.charge",
            "not supported yet",
        );
        assert_eq!(notes(&text), noted);
    }
}

#[test]
fn a_command_the_kind_does_not_take_is_planned_all_the_same() {
    let wanted = plan(HYBRID, CommandName::Charge, CHARGE).unwrap();
    for kind in ["meter", "hv_battery", "heat pump"] {
        assert_eq!(
            plan(&of_kind(kind), CommandName::Charge, CHARGE).unwrap(),
            wanted
        );
    }
}
