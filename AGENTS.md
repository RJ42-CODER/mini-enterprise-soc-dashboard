# AAVISHKAR 2026–27 development instructions

**Attack-Resilient Automated Defence: Preventing Unintended Network Disruption in Enterprise Security Systems** is an undergraduate Engineering & Technology project at Vidyalankar Institute of Technology. The research objective is to measure whether separate evidence, attribution, authorization, and verification checks reduce unintended network disruption in enterprise defensive automation. Treat effectiveness and novelty as research questions and tie claims to recorded evidence.

## Workspace and architecture

- Develop standalone research code in `research_engine/`, synthetic tests in `research_tests/`, and research documentation in `research_docs/`. Keep existing tracked SOC and Secure Portal application files unchanged during standalone research development. The research branch is `avishkar-research` and the application baseline is `cc700e87c71d2b0b91584a43deeaf536b9f2352c`.
- The SOC Dashboard is this workspace. The Secure Portal is at `C:\secure-portal`. Its `soc_project` directory is a junction to this workspace.
- The Windows host runs VirtualBox with isolated internal networks and NAT disabled. CN-Router uses `192.168.10.1`, `192.168.20.1`, and `192.168.30.1` with persistent default-deny nftables forwarding. CN-Server / Secure Portal uses `192.168.30.10`, Secure-Dashboard / SOC uses `192.168.30.20`, and Kali uses `192.168.10.10`.
- The portal WAF operates in MONITOR mode. The SOC operates in DRY-RUN mode with enforcement disabled. Preserve these boundaries during standalone research.

## Safety and scope

- Keep standalone work offline, with synthetic fixtures and no live databases or `.env` secrets. VM or service startup, firewall commands, network changes, and enforcement are outside standalone development scope. Leave application files and recovery assets untouched.
- Use local working-tree changes. Commits, pushes, dependency installations, and live experiments require explicit authorization. Advance to another research phase only when requested.
- Record measured results with their scope and provenance. Label project records supplied by the team, results reproduced locally, and mechanisms proposed for future evaluation.

## Coding and testing

- Use standard-library Python compatible with 3.12 and 3.13. Keep trust inputs explicit, decisions deterministic with a supplied UTC clock, and failures conservative and structured. Return stable reason codes and keep secrets out of diagnostics.
- Preserve the security intent of existing tests. Add focused synthetic regression tests for confirmed failures, including ordering and boundary cases that affect decisions. Use fixed inputs and clocks and assert both outcomes and reason codes where applicable.
- Run `python -m unittest discover -s research_tests -v` from this directory. Record the actual outcome in `PROJECT_STATE.md`, including any environment limitation. Keep the phase design aligned with implemented behavior.
