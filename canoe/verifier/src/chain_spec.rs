use alloy_genesis::Genesis;
use alloy_primitives::B256;
use reth_chainspec::{Chain, ChainSpec, ChainSpecBuilder, HOLESKY, MAINNET, SEPOLIA};
use reth_evm::spec_by_timestamp_and_block_number;
use revm_primitives::hardfork::SpecId;

/// derive_chain_spec_id by locating the active fork with timestamp and block number
pub fn derive_chain_spec_id(
    l1_chain_id: u64,
    l1_head_block_timestamp: u64,
    l1_head_block_number: u64,
) -> SpecId {
    match l1_chain_id {
        // mainnet
        1 => spec_by_timestamp_and_block_number(
            MAINNET.as_ref(),
            l1_head_block_timestamp,
            l1_head_block_number,
        ),
        // sepolia
        11155111 => spec_by_timestamp_and_block_number(
            SEPOLIA.as_ref(),
            l1_head_block_timestamp,
            l1_head_block_number,
        ),
        // holesky
        17000 => spec_by_timestamp_and_block_number(
            HOLESKY.as_ref(),
            l1_head_block_timestamp,
            l1_head_block_number,
        ),
        // kurtosis devnet
        3151908 => {
            let chain_spec = create_kurtosis_chain_spec();
            spec_by_timestamp_and_block_number(
                &chain_spec,
                l1_head_block_timestamp,
                l1_head_block_number,
            )
        }
        _ => panic!("unsupported chain id"),
    }
}

/// derive_chain_spec locates spec by chain id
pub fn derive_chain_spec_genesis_hash(l1_chain_id: u64) -> B256 {
    match l1_chain_id {
        // mainnet
        1 => MAINNET.genesis_hash(),
        // sepolia
        11155111 => SEPOLIA.genesis_hash(),
        // holesky
        17000 => HOLESKY.genesis_hash(),
        // kurtosis devnet
        3151908 => {
            let chain_spec = create_kurtosis_chain_spec();
            chain_spec.genesis_hash()
        }
        _ => panic!("unsupported chain id"),
    }
}

/// create_kurtosis_chain_spec provides a testing utility for kurtosis devnet.
/// the latest active fork is prague
pub fn create_kurtosis_chain_spec() -> ChainSpec {
    ChainSpecBuilder::default()
        .chain(Chain::from_id(3151908))
        .genesis(Genesis::default())
        .homestead_activated()
        .byzantium_activated()
        .constantinople_activated()
        .petersburg_activated()
        .istanbul_activated()
        .berlin_activated()
        .london_activated()
        .shanghai_activated()
        .cancun_activated()
        .prague_activated()
        .build()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mainnet_amsterdam_activates_at_scheduled_timestamp() {
        let activation_timestamp = 1_800_974_423;
        let post_merge_block = 27_000_000;

        assert_eq!(
            derive_chain_spec_id(1, activation_timestamp - 1, post_merge_block),
            SpecId::OSAKA
        );
        assert_eq!(
            derive_chain_spec_id(1, activation_timestamp, post_merge_block),
            SpecId::AMSTERDAM
        );
    }

    #[test]
    fn test_create_kurtosis_chain_spec() {
        let chain_spec = create_kurtosis_chain_spec();
        let spec_id = spec_by_timestamp_and_block_number(&chain_spec, 100, 100);
        assert_eq!(spec_id, SpecId::PRAGUE);
    }
}
