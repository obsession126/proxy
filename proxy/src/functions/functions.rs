
use std::collections::HashSet;





fn jaccard_similarity<T: Eq + std::hash::Hash>(set_a: &HashSet<T>, set_b: &HashSet<T>) -> f64 {
    let intersection = set_a.intersection(set_b).count();
    let union = set_a.union(set_b).count();

    if union == 0 {
        return 1.0; 
    }

    intersection as f64 / union as f64
}





fn cosine_similarity(a: &Array1<f64>, b: &Array1<f64>) -> f64 {
    let dot = a.dot(b);
    let norm_a = a.dot(a).sqrt();
    let norm_b = b.dot(b).sqrt();
    
    if norm_a == 0.0 || norm_b == 0.0 {
        return 0.0;
    }
    
    dot / (norm_a * norm_b)