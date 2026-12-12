mod builder;
mod custom;
mod dns_build;
mod dns_files;
mod mihomo;
mod punycode;
mod rule_files;
mod server_dns;
mod write;
mod xray;

pub use builder::{
    build_singbox_config, chain_hop_outbound_tag, explicit_set_pool_tags, generate_api_secret,
    outbound_tag, rule_set_is_empty_for_config, BuildOptions, ProbeLane, SidecarPlan, SidecarPort,
    DIAG_INBOUND_PORT, DIAG_SELECTOR_TAG, PROBE_FALLBACK_PORT, PROBE_INBOUND_TAG,
};
pub use custom::{inspect_mihomo_config, inspect_singbox_config, inspect_xray_config};
pub use dns_build::lookup_hosts;
pub use dns_files::dump_dns_rules_file;
pub use mihomo::{build_mihomo_config, build_mihomo_sidecar_config};
pub use punycode::to_ascii_domain;
pub use rule_files::{dump_rule_set_files, remove_rule_set_files};
pub use write::{
    active_config_path, active_yaml_config_path, raw_subscription_path, read_raw_subscription,
    remove_custom_config, remove_raw_subscription, write_active_config, write_active_yaml_config,
    write_custom_config, write_mihomo_sidecar_config, write_raw_subscription,
    write_xray_sidecar_config,
};
pub use xray::{build_xray_config, build_xray_sidecar_config};
