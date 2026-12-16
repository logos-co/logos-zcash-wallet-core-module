//! Networks the wallet runs on, as consensus parameters.

use std::sync::OnceLock;

use serde::Deserialize;
use zcash_protocol::consensus::{self, BlockHeight, NetworkType, NetworkUpgrade, Parameters};
use zcash_protocol::local_consensus::LocalNetwork;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ZNetwork {
    Main,
    Test,
    /// A local test chain; its upgrade heights come from `regtest.json`. Test harnesses only.
    Regtest,
}

/// Upgrade heights for regtest, as zebrad's `[network.testnet_parameters.activation_heights]`.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub struct RegtestHeights {
    pub overwinter: Option<u32>,
    pub sapling: Option<u32>,
    pub blossom: Option<u32>,
    pub heartwood: Option<u32>,
    pub canopy: Option<u32>,
    pub nu5: Option<u32>,
    pub nu6: Option<u32>,
    pub nu6_1: Option<u32>,
    pub nu6_2: Option<u32>,
    pub nu6_3: Option<u32>,
    pub nu7: Option<u32>,
    #[serde(default)]
    pub nu8: Option<u32>,
}

static REGTEST: OnceLock<LocalNetwork> = OnceLock::new();

/// Sets the regtest upgrade heights once per process; later calls are ignored.
pub fn configure_regtest(h: &RegtestHeights) {
    use NetworkUpgrade::*;
    let steps: Vec<(NetworkUpgrade, BlockHeight)> = [
        (Overwinter, h.overwinter), (Sapling, h.sapling), (Blossom, h.blossom), (Heartwood, h.heartwood),
        (Canopy, h.canopy), (Nu5, h.nu5), (Nu6, h.nu6), (Nu6_1, h.nu6_1), (Nu6_2, h.nu6_2),
        (Nu6_3, h.nu6_3), (Nu7, h.nu7), (Nu8, h.nu8),
    ]
    .into_iter()
    .filter_map(|(nu, v)| v.map(|v| (nu, BlockHeight::from(v))))
    .collect();
    // Heights out of upgrade order leave regtest unconfigured.
    if let Ok(net) = LocalNetwork::new(&steps) {
        let _ = REGTEST.set(net);
    }
}

pub fn regtest_configured() -> bool {
    REGTEST.get().is_some()
}

impl ZNetwork {
    pub fn name(self) -> &'static str {
        match self {
            ZNetwork::Main => "mainnet",
            ZNetwork::Test => "testnet",
            ZNetwork::Regtest => "regtest",
        }
    }

    /// Regtest only parses once its heights are configured.
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "mainnet" | "main" => Some(ZNetwork::Main),
            "testnet" | "test" => Some(ZNetwork::Test),
            "regtest" if regtest_configured() => Some(ZNetwork::Regtest),
            _ => None,
        }
    }

    /// The chain name lightwalletd reports in GetLightdInfo.
    pub fn lightd_chain_name(self) -> &'static str {
        match self {
            ZNetwork::Main => "main",
            ZNetwork::Test => "test",
            ZNetwork::Regtest => "regtest",
        }
    }

    /// Whether a server's reported chain name fits. Zebra names regtest "test", zcashd "regtest".
    pub fn accepts_lightd_chain(self, name: &str) -> bool {
        name == self.lightd_chain_name() || (self == ZNetwork::Regtest && name == "test")
    }

    /// The consensus branch ID at `height`, as lightwalletd prints it.
    pub fn branch_id_hex(self, height: BlockHeight) -> String {
        format!("{:08x}", u32::from(consensus::BranchId::for_height(&self, height)))
    }

    /// Whether a server at `tip` reporting `branch` is on this chain. lightwalletd and Zebra
    /// report the tip's branch, which lags one block at an upgrade, so the next block's passes too.
    pub fn accepts_branch(self, branch: &str, tip: u32) -> bool {
        [tip, tip + 1].iter().any(|h| branch.eq_ignore_ascii_case(&self.branch_id_hex(BlockHeight::from(*h))))
    }
}

impl Parameters for ZNetwork {
    fn network_type(&self) -> NetworkType {
        match self {
            ZNetwork::Main => NetworkType::Main,
            ZNetwork::Test => NetworkType::Test,
            ZNetwork::Regtest => NetworkType::Regtest,
        }
    }

    fn activation_height(&self, nu: NetworkUpgrade) -> Option<BlockHeight> {
        match self {
            ZNetwork::Main => consensus::Network::MainNetwork.activation_height(nu),
            ZNetwork::Test => consensus::Network::TestNetwork.activation_height(nu),
            ZNetwork::Regtest => REGTEST.get().and_then(|l| l.activation_height(nu)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mainnet_branch_after_nu7() {
        // ZIP 259 activates NU7 on mainnet at 3,543,405; zcash_protocol 0.11.0 carries it.
        assert_eq!(ZNetwork::Main.activation_height(NetworkUpgrade::Nu7), Some(BlockHeight::from(3_543_405)));
        assert_eq!(ZNetwork::Main.branch_id_hex(BlockHeight::from(3_543_405)), "77190ad9");
        assert_ne!(ZNetwork::Main.branch_id_hex(BlockHeight::from(3_543_404)), "77190ad9");
    }

    #[test]
    fn branch_after_nu8() {
        // NU8 activates on mainnet at 3,685,000 and testnet at 4,726,000, branch 0x42e13092.
        assert_eq!(ZNetwork::Main.branch_id_hex(BlockHeight::from(3_685_000)), "42e13092");
        assert_eq!(ZNetwork::Main.branch_id_hex(BlockHeight::from(3_684_999)), "77190ad9");
        assert_eq!(ZNetwork::Test.branch_id_hex(BlockHeight::from(4_726_000)), "42e13092");
        // A server whose tip is the block below activation reports either branch.
        assert!(ZNetwork::Main.accepts_branch("42e13092", 3_684_999));
        assert!(!ZNetwork::Main.accepts_branch("77190ad9", 3_685_000));
    }

    #[test]
    fn testnet_branch_after_nu7() {
        // Testnet NU7 activated at 4,465,026 (ZIP 259); the server reported 77190ad9 above it.
        assert_eq!(ZNetwork::Test.branch_id_hex(BlockHeight::from(4_476_424)), "77190ad9");
        assert_ne!(ZNetwork::Test.branch_id_hex(BlockHeight::from(4_465_025)), "77190ad9");
    }

    #[test]
    fn a_server_reports_its_tips_branch() {
        let before = ZNetwork::Test.branch_id_hex(BlockHeight::from(4_465_025));
        // The block below NU7: the tip's branch and the next block's both pass.
        assert!(ZNetwork::Test.accepts_branch(&before, 4_465_025));
        assert!(ZNetwork::Test.accepts_branch("77190AD9", 4_465_025));
        // Past it, the old branch is the chain that split off.
        assert!(!ZNetwork::Test.accepts_branch(&before, 4_465_026));
        assert!(ZNetwork::Test.accepts_branch("77190ad9", 4_476_424));
    }
}
