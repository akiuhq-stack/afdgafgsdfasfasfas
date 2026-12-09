//! Sondes K8S uniquement : ports 10250, 10255, 6443, 8001, 8443

use crate::types::{Host, Provenance, WorkItem};
use std::sync::Arc;

pub fn generate_probe_items(host: &str, scheme: &str) -> Vec<WorkItem> {
    let host_arc = Arc::from(host);
    let mut items = Vec::new();
    
    // Port 10250 : kubelet
    for path in ["/pods", "/metrics", "/healthz"] {
        items.push(WorkItem {
            url_id: crate::types::UrlId(0),
            url: format!("{}://{}:10250{}", scheme, host, path),
            host: Host { name: Arc::clone(&host_arc) },
            depth: 0,
            provenance: Provenance::Probe,
            priority: 90,
            deadline_ms: None,
        });
    }
    
    // Port 10255 : kubelet read-only
    for path in ["/pods", "/stats"] {
        items.push(WorkItem {
            url_id: crate::types::UrlId(0),
            url: format!("{}://{}:10255{}", scheme, host, path),
            host: Host { name: Arc::clone(&host_arc) },
            depth: 0,
            provenance: Provenance::Probe,
            priority: 90,
            deadline_ms: None,
        });
    }
    
    // Port 6443 : kube-apiserver
    for path in ["/version", "/api", "/api/v1", "/healthz"] {
        items.push(WorkItem {
            url_id: crate::types::UrlId(0),
            url: format!("{}://{}:6443{}", scheme, host, path),
            host: Host { name: Arc::clone(&host_arc) },
            depth: 0,
            provenance: Provenance::Probe,
            priority: 90,
            deadline_ms: None,
        });
    }
    
    // Port 8001 : kubectl proxy
    items.push(WorkItem {
        url_id: crate::types::UrlId(0),
        url: format!("{}://{}:8001/api/v1", scheme, host),
        host: Host { name: Arc::clone(&host_arc) },
        depth: 0,
        provenance: Provenance::Probe,
        priority: 90,
        deadline_ms: None,
    });
    
    // Port 8443 : alternative HTTPS
    for path in ["/api", "/healthz"] {
        items.push(WorkItem {
            url_id: crate::types::UrlId(0),
            url: format!("{}://{}:8443{}", scheme, host, path),
            host: Host { name: Arc::clone(&host_arc) },
            depth: 0,
            provenance: Provenance::Probe,
            priority: 90,
            deadline_ms: None,
        });
    }
    
    items
}
