use crate::artifact::{ArtifactIntegrity, ArtifactKind};
use crate::error::{IntegrityError, Result};
use crate::hash::{hash_components, Sha256Digest};
use crate::identity::{CertificateBinding, PackageBinding};
use crate::region::DexIntegrity;
use nexora_shield_crypto::deobfuscate_seeded;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

/// HKDF/domain label, seeded-keystream-obfuscated (round 11 Fase C tarea 3,
/// re-keyed Fase A H5).
const INTEGRITY_NODE_LABEL_OBFUSCATED: &[u8] = &[
    0xcb, 0x89, 0x4c, 0x97, 0x51, 0xd5, 0x4d, 0x3b, 0xb0, 0x0f, 0x99, 0xc6, 0x15, 0x1b, 0xbe, 0x45,
    0x45, 0x14, 0x69, 0x84, 0x50, 0x62, 0xa1, 0xc1, 0xd4, 0xb7, 0x3e, 0xc2, 0x97, 0xb8, 0x25, 0x78,
];
const INTEGRITY_NODE_LABEL_SEED: u64 = 0x5eed_0000_0000_0006;
/// HKDF/domain label, seeded-keystream-obfuscated (round 11 Fase C tarea 3,
/// re-keyed Fase A H5).
const INTEGRITY_GRAPH_ROOT_LABEL_OBFUSCATED: &[u8] = &[
    0xf4, 0x76, 0x1c, 0xc1, 0x30, 0x79, 0x29, 0xff, 0x1f, 0xe5, 0x5a, 0xc7, 0xd0, 0xe3, 0xbe, 0x2a,
    0x11, 0x0a, 0xaa, 0xd9, 0x97, 0x91, 0xaa, 0x8a, 0x1e, 0xe0, 0x9c, 0xd0, 0x2d, 0x85, 0x9e, 0x80,
    0x66, 0xea, 0x39, 0xd6, 0x74, 0x98,
];
const INTEGRITY_GRAPH_ROOT_LABEL_SEED: u64 = 0x5eed_0000_0000_0007;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IntegrityNodeKind {
    Certificate,
    Package,
    DexFile,
    DexRegion,
    Resource,
    Native,
}

impl IntegrityNodeKind {
    const fn label(self) -> &'static [u8] {
        match self {
            Self::Certificate => b"certificate",
            Self::Package => b"package",
            Self::DexFile => b"dex-file",
            Self::DexRegion => b"dex-region",
            Self::Resource => b"resource",
            Self::Native => b"native",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IntegrityNode {
    pub id: Sha256Digest,
    pub kind: IntegrityNodeKind,
    pub label: String,
    pub expected: Sha256Digest,
    pub critical: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct IntegrityEdge {
    pub from: Sha256Digest,
    pub to: Sha256Digest,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IntegrityGraph {
    pub nodes: Vec<IntegrityNode>,
    pub edges: Vec<IntegrityEdge>,
    pub root: Sha256Digest,
}

impl IntegrityGraph {
    pub fn build(
        certificate: &CertificateBinding,
        package: &PackageBinding,
        dex_files: &[DexIntegrity],
        artifacts: &[ArtifactIntegrity],
    ) -> Result<Self> {
        let certificate_node = node(
            IntegrityNodeKind::Certificate,
            "signing-certificate",
            certificate.fingerprint(),
            true,
        );
        let package_node = node(
            IntegrityNodeKind::Package,
            &format!("package:{}", package.application_id),
            package.fingerprint(),
            true,
        );

        let mut nodes = vec![certificate_node.clone(), package_node.clone()];
        let mut edges = vec![IntegrityEdge {
            from: certificate_node.id,
            to: package_node.id,
        }];
        let mut seen_labels = BTreeSet::new();
        seen_labels.insert(certificate_node.label.clone());
        seen_labels.insert(package_node.label.clone());

        for dex in dex_files {
            let file_node = node(
                IntegrityNodeKind::DexFile,
                &format!("dex:{}:file", dex.name),
                dex.file_digest,
                true,
            );
            insert_unique(&mut seen_labels, &file_node.label)?;
            edges.push(IntegrityEdge {
                from: package_node.id,
                to: file_node.id,
            });

            for region in &dex.regions {
                let region_node = node(
                    IntegrityNodeKind::DexRegion,
                    &format!("dex:{}:{}", dex.name, region.label),
                    region.digest,
                    true,
                );
                insert_unique(&mut seen_labels, &region_node.label)?;
                edges.push(IntegrityEdge {
                    from: file_node.id,
                    to: region_node.id,
                });
                nodes.push(region_node);
            }
            nodes.push(file_node);
        }

        for artifact in artifacts {
            let kind = match artifact.kind {
                ArtifactKind::Resource => IntegrityNodeKind::Resource,
                ArtifactKind::Native => IntegrityNodeKind::Native,
            };
            let artifact_node = node(
                kind,
                &format!("artifact:{}:{}", kind_text(kind), artifact.path),
                artifact.digest,
                matches!(artifact.kind, ArtifactKind::Native),
            );
            insert_unique(&mut seen_labels, &artifact_node.label)?;
            edges.push(IntegrityEdge {
                from: package_node.id,
                to: artifact_node.id,
            });
            nodes.push(artifact_node);
        }

        nodes.sort_by_key(|entry| entry.id);
        edges.sort();
        validate_graph(&nodes, &edges)?;
        let root = graph_root(&nodes, &edges);
        Ok(Self { nodes, edges, root })
    }

    pub fn from_parts(
        mut nodes: Vec<IntegrityNode>,
        mut edges: Vec<IntegrityEdge>,
    ) -> Result<Self> {
        nodes.sort_by_key(|entry| entry.id);
        edges.sort();
        validate_graph(&nodes, &edges)?;
        let root = graph_root(&nodes, &edges);
        Ok(Self { nodes, edges, root })
    }

    pub fn with_edges(&self, edges: Vec<IntegrityEdge>) -> Result<Self> {
        Self::from_parts(self.nodes.clone(), edges)
    }

    pub fn validate(&self) -> Result<()> {
        validate_graph(&self.nodes, &self.edges)?;
        let observed = graph_root(&self.nodes, &self.edges);
        if observed != self.root {
            return Err(IntegrityError::InvalidGraph(
                "stored graph root does not match nodes/edges".into(),
            ));
        }
        Ok(())
    }

    #[must_use]
    pub fn node(&self, id: Sha256Digest) -> Option<&IntegrityNode> {
        self.nodes.iter().find(|node| node.id == id)
    }

    #[must_use]
    pub fn by_label(&self, label: &str) -> Option<&IntegrityNode> {
        self.nodes.iter().find(|node| node.label == label)
    }
}

fn node(
    kind: IntegrityNodeKind,
    label: &str,
    expected: Sha256Digest,
    critical: bool,
) -> IntegrityNode {
    let id = hash_components(
        &deobfuscate_seeded(INTEGRITY_NODE_LABEL_OBFUSCATED, INTEGRITY_NODE_LABEL_SEED),
        [kind.label(), label.as_bytes()],
    );
    IntegrityNode {
        id,
        kind,
        label: label.to_owned(),
        expected,
        critical,
    }
}

fn insert_unique(seen: &mut BTreeSet<String>, label: &str) -> Result<()> {
    if seen.insert(label.to_owned()) {
        Ok(())
    } else {
        Err(IntegrityError::InvalidGraph(format!(
            "duplicate integrity node label '{label}'"
        )))
    }
}

fn validate_graph(nodes: &[IntegrityNode], edges: &[IntegrityEdge]) -> Result<()> {
    if nodes.is_empty() {
        return Err(IntegrityError::InvalidGraph("graph has no nodes".into()));
    }
    let ids = nodes.iter().map(|node| node.id).collect::<BTreeSet<_>>();
    if ids.len() != nodes.len() {
        return Err(IntegrityError::InvalidGraph(
            "graph contains duplicate node IDs".into(),
        ));
    }
    let labels = nodes
        .iter()
        .map(|node| node.label.as_str())
        .collect::<BTreeSet<_>>();
    if labels.len() != nodes.len() {
        return Err(IntegrityError::InvalidGraph(
            "graph contains duplicate labels".into(),
        ));
    }
    let unique_edges = edges.iter().collect::<BTreeSet<_>>();
    if unique_edges.len() != edges.len() {
        return Err(IntegrityError::InvalidGraph(
            "graph contains duplicate edges".into(),
        ));
    }

    for edge in edges {
        if edge.from == edge.to || !ids.contains(&edge.from) || !ids.contains(&edge.to) {
            return Err(IntegrityError::InvalidGraph(
                "graph contains invalid/self-referential edge".into(),
            ));
        }
    }

    let incoming = edges.iter().fold(
        BTreeMap::<Sha256Digest, usize>::new(),
        |mut counts, edge| {
            *counts.entry(edge.to).or_default() += 1;
            counts
        },
    );
    let roots = nodes
        .iter()
        .filter(|node| incoming.get(&node.id).copied().unwrap_or(0) == 0)
        .collect::<Vec<_>>();
    if roots.len() != 1 || roots[0].kind != IntegrityNodeKind::Certificate {
        return Err(IntegrityError::InvalidGraph(
            "graph must have exactly one certificate root".into(),
        ));
    }
    let mut remaining = incoming;
    let mut children = BTreeMap::<Sha256Digest, Vec<Sha256Digest>>::new();
    for edge in edges {
        children.entry(edge.from).or_default().push(edge.to);
    }
    let mut ready = VecDeque::from([roots[0].id]);
    let mut visited = 0;
    while let Some(id) = ready.pop_front() {
        visited += 1;
        for child in children.get(&id).into_iter().flatten() {
            let count = remaining
                .get_mut(child)
                .ok_or_else(|| IntegrityError::InvalidGraph("missing graph dependency".into()))?;
            *count = count.checked_sub(1).ok_or_else(|| {
                IntegrityError::InvalidGraph("invalid graph dependency count".into())
            })?;
            if *count == 0 {
                ready.push_back(*child);
            }
        }
    }
    if visited != nodes.len() {
        return Err(IntegrityError::InvalidGraph(
            "graph contains a cycle or unreachable nodes".into(),
        ));
    }
    Ok(())
}

fn graph_root(nodes: &[IntegrityNode], edges: &[IntegrityEdge]) -> Sha256Digest {
    let mut components = Vec::<Vec<u8>>::new();
    for node in nodes {
        components.push(node.id.as_bytes().to_vec());
        components.push(node.kind.label().to_vec());
        components.push(node.label.as_bytes().to_vec());
        components.push(node.expected.as_bytes().to_vec());
        components.push(vec![u8::from(node.critical)]);
    }
    components.push(b"edges".to_vec());
    for edge in edges {
        components.push(edge.from.as_bytes().to_vec());
        components.push(edge.to.as_bytes().to_vec());
    }
    hash_components(
        &deobfuscate_seeded(
            INTEGRITY_GRAPH_ROOT_LABEL_OBFUSCATED,
            INTEGRITY_GRAPH_ROOT_LABEL_SEED,
        ),
        components.iter().map(Vec::as_slice),
    )
}

const fn kind_text(kind: IntegrityNodeKind) -> &'static str {
    match kind {
        IntegrityNodeKind::Certificate => "certificate",
        IntegrityNodeKind::Package => "package",
        IntegrityNodeKind::DexFile => "dex",
        IntegrityNodeKind::DexRegion => "dex-region",
        IntegrityNodeKind::Resource => "resource",
        IntegrityNodeKind::Native => "native",
    }
}

#[cfg(test)]
mod obfuscated_labels_tests {
    use super::*;
    use nexora_shield_crypto::deobfuscate_seeded;

    #[test]
    fn obfuscated_labels_decode_to_the_literals() {
        assert_eq!(
            deobfuscate_seeded(INTEGRITY_NODE_LABEL_OBFUSCATED, INTEGRITY_NODE_LABEL_SEED),
            b"NexoraShield:D:integrity-node:v1"
        );
        assert_eq!(
            deobfuscate_seeded(
                INTEGRITY_GRAPH_ROOT_LABEL_OBFUSCATED,
                INTEGRITY_GRAPH_ROOT_LABEL_SEED
            ),
            b"NexoraShield:D:integrity-graph-root:v1"
        );
    }
}
