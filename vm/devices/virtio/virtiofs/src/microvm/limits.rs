// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! microVM inode, alias, and path allocation limits.

use super::profile::MicroVmFsBounds;
use super::state::relative_path_encoded_len;
use super::state::validate_relative_path;
use crate::InodeMap;
use crate::inode::VirtioFsInode;
use crate::inode::exchanged_path;
use crate::inode::renamed_path;
use std::collections::BTreeSet;
use std::path::Path;
use std::sync::Arc;

impl InodeMap {
    pub(crate) fn insert_microvm(
        &mut self,
        inode: VirtioFsInode,
        bounds: &MicroVmFsBounds,
    ) -> lx::Result<(Arc<VirtioFsInode>, u64)> {
        self.preflight_microvm_insert(&inode, bounds)?;
        self.insert(inode)
    }

    pub(crate) fn preflight_microvm_insert(
        &self,
        inode: &VirtioFsInode,
        bounds: &MicroVmFsBounds,
    ) -> lx::Result<()> {
        self.preflight_microvm_insert_with(inode, false, bounds)
    }

    /// Checks an insert of `inode` with the node ID that a reservation holds
    /// (see [`InodeMap::insert_reserved`]).
    ///
    /// Unlike [`Self::preflight_microvm_insert`], this does not check that the
    /// table can hand out another node ID, since the insert takes none: a
    /// request that reserved the last node ID, `u64::MAX - 1`, must still be
    /// able to insert the node of the object that it has made on the host,
    /// rather than fail and leave that object there without a node. The
    /// inode and alias limits apply as to any insert.
    pub(crate) fn preflight_microvm_reserved_insert(
        &self,
        inode: &VirtioFsInode,
        bounds: &MicroVmFsBounds,
    ) -> lx::Result<()> {
        self.preflight_microvm_insert_with(inode, true, bounds)
    }

    /// Checks an insert of `inode`, whose node, if it adds one, takes the node
    /// ID that a reservation holds if `reserved`, and otherwise the table's
    /// next node ID.
    fn preflight_microvm_insert_with(
        &self,
        inode: &VirtioFsInode,
        reserved: bool,
        bounds: &MicroVmFsBounds,
    ) -> lx::Result<()> {
        let path = inode.clone_path();
        Self::validate_microvm_alias_path(&path, bounds)?;
        // The insert aliases the inode under the dedup key only if it reuses
        // that inode, and otherwise adds a node (see `Self::dedup_entry`).
        if let Some(existing) = self.reused(inode) {
            return self.preflight_microvm_alias_add(existing, &path, bounds);
        }
        self.preflight_microvm_node(&path, reserved, bounds)
    }

    pub(crate) fn preflight_microvm_new_inode(
        &self,
        path: &Path,
        bounds: &MicroVmFsBounds,
    ) -> lx::Result<()> {
        self.preflight_microvm_node(path, false, bounds)
    }

    /// Checks a new node at `path` against the inode and alias limits and,
    /// unless a reservation holds its node ID (`reserved`), checks that the
    /// table can hand out its next node ID.
    fn preflight_microvm_node(
        &self,
        path: &Path,
        reserved: bool,
        bounds: &MicroVmFsBounds,
    ) -> lx::Result<()> {
        Self::validate_microvm_alias_path(path, bounds)?;
        if self.inodes_by_node_id.values.len() >= bounds.max_inodes
            || (!reserved && !self.inodes_by_node_id.can_insert())
        {
            return Err(lx::Error::ENOSPC);
        }
        let (alias_count, alias_bytes) = self.microvm_alias_usage();
        if alias_count >= bounds.max_aliases {
            return Err(lx::Error::ENOSPC);
        }
        let path_bytes = relative_path_encoded_len(path)?;
        if alias_bytes
            .checked_add(path_bytes)
            .is_none_or(|bytes| bytes > bounds.max_alias_bytes)
        {
            return Err(lx::Error::E2BIG);
        }
        Ok(())
    }

    pub(crate) fn preflight_microvm_alias_add(
        &self,
        inode: &VirtioFsInode,
        path: &Path,
        bounds: &MicroVmFsBounds,
    ) -> lx::Result<()> {
        Self::validate_microvm_alias_path(path, bounds)?;
        if inode.has_alias(path) {
            return Ok(());
        }
        if inode.alias_count() >= bounds.max_aliases_per_inode {
            return Err(lx::Error::ENOSPC);
        }
        let (alias_count, alias_bytes) = self.microvm_alias_usage();
        if alias_count >= bounds.max_aliases {
            return Err(lx::Error::ENOSPC);
        }
        let path_bytes = relative_path_encoded_len(path)?;
        if alias_bytes
            .checked_add(path_bytes)
            .is_none_or(|bytes| bytes > bounds.max_alias_bytes)
        {
            return Err(lx::Error::E2BIG);
        }
        Ok(())
    }

    pub(crate) fn preflight_microvm_rename(
        &self,
        volume_id: u32,
        old: &Path,
        new: &Path,
        exchange: bool,
        bounds: &MicroVmFsBounds,
    ) -> lx::Result<()> {
        Self::validate_microvm_alias_path(new, bounds)?;
        let mut alias_count = 0usize;
        let mut alias_bytes = 0usize;
        for inode in self.inodes_by_node_id.values.values() {
            let mut aliases: BTreeSet<_> = inode.aliases().into_iter().collect();
            if inode.volume_id() == volume_id && exchange {
                aliases = aliases
                    .iter()
                    .map(|alias| exchanged_path(alias, old, new))
                    .collect();
            } else if inode.volume_id() == volume_id {
                aliases.retain(|alias| !alias.starts_with(new));
                let replacements: Vec<_> = aliases
                    .iter()
                    .filter_map(|alias| {
                        alias
                            .strip_prefix(old)
                            .ok()
                            .map(|suffix| (alias.clone(), renamed_path(new, suffix)))
                    })
                    .collect();
                for (old_alias, new_alias) in replacements {
                    aliases.remove(&old_alias);
                    aliases.insert(new_alias);
                }
            }
            if aliases.len() > bounds.max_aliases_per_inode {
                return Err(lx::Error::ENOSPC);
            }
            alias_count = alias_count
                .checked_add(aliases.len())
                .ok_or(lx::Error::ENOSPC)?;
            if alias_count > bounds.max_aliases {
                return Err(lx::Error::ENOSPC);
            }
            for alias in aliases {
                Self::validate_microvm_alias_path(&alias, bounds)?;
                alias_bytes = alias_bytes
                    .checked_add(relative_path_encoded_len(&alias)?)
                    .ok_or(lx::Error::E2BIG)?;
                if alias_bytes > bounds.max_alias_bytes {
                    return Err(lx::Error::E2BIG);
                }
            }
        }
        Ok(())
    }

    pub(crate) fn microvm_alias_usage(&self) -> (usize, usize) {
        (self.total_alias_count, self.total_alias_bytes)
    }

    fn validate_microvm_alias_path(path: &Path, bounds: &MicroVmFsBounds) -> lx::Result<()> {
        validate_relative_path(path, true)?;
        if relative_path_encoded_len(path)? > bounds.max_path_bytes {
            return Err(lx::Error::E2BIG);
        }
        Ok(())
    }
}
