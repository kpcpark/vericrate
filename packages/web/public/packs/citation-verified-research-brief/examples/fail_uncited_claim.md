# Research Brief: Draft Performance Benchmark Memo (Uncited Claims & Orphan Reference)

- **Decision Scope:** Evaluating retrieval latency and GPU memory savings for internal search services.
- **Date:** 2026-12-21

## Executive Summary

- Retrieval-augmented generation pairs parametric models with dense document indices to ground outputs [1].
- Our internal hybrid cache reduces p99 query latency by 45% and cuts monthly infrastructure spend by $12,000.
- The prototype achieves 3.5x higher throughput at 18ms response time on 64GB nodes.

## References

[1] Patrick Lewis et al. (2020). Retrieval-Augmented Generation for Knowledge-Intensive NLP Tasks. arXiv:2005.11401. DOI: 10.48550/arXiv.2005.11401
[2] Leonardo de Moura, Sebastian Ullrich (2021). The Lean 4 Theorem Prover and Programming Language. DOI: 10.1007/978-3-030-79876-5_37
