# Vision Quest for VS Code

Vision Quest provides `.vq` highlighting, registry-derived verifier completions, source diagnostics, an Activity Bar security workspace, safe CLI execution, target selection, generated-artifact navigation, reports, and the complete offline developer guide.

Requirements: Node.js 22.16+. The extension includes the Vision Quest CLI and uses a workspace copy when `visionQuest.cliPath` points to one. C and x86 execution also require `cc`; x86 requires Linux x86-64.

Active checks always require an authorization confirmation. Processes are started without a shell, reports are sanitized by the shared reporting layer, and unsupported targets are reported explicitly.
