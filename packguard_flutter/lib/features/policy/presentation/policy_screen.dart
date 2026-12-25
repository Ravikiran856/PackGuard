import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../../../core/theme/app_colors.dart';
import '../../../core/widgets/skeleton_loader.dart';
import '../application/policy_providers.dart';
import '../data/models/policy_model.dart';

class PolicyScreen extends ConsumerStatefulWidget {
  const PolicyScreen({super.key});

  @override
  ConsumerState<PolicyScreen> createState() => _PolicyScreenState();
}

class _PolicyScreenState extends ConsumerState<PolicyScreen> {
  PolicyModel? _draft;
  bool _saving = false;
  final _allowController = TextEditingController();
  final _denyController = TextEditingController();

  @override
  void dispose() {
    _allowController.dispose();
    _denyController.dispose();
    super.dispose();
  }

  void _addPackage(bool isAllow) {
    final ctrl = isAllow ? _allowController : _denyController;
    final raw = ctrl.text.trim().toLowerCase().replaceAll('_', '-');
    if (raw.isEmpty || _draft == null) return;
    ctrl.clear();

    setState(() {
      if (isAllow) {
        final nextAllow = {..._draft!.allowlist, raw}.toList();
        final nextDeny = _draft!.denylist.where((p) => p != raw).toList();
        _draft = _draft!.copyWith(allowlist: nextAllow, denylist: nextDeny);
      } else {
        final nextDeny = {..._draft!.denylist, raw}.toList();
        final nextAllow = _draft!.allowlist.where((p) => p != raw).toList();
        _draft = _draft!.copyWith(allowlist: nextAllow, denylist: nextDeny);
      }
    });
  }

  Future<void> _save() async {
    if (_draft == null || _saving) return;
    setState(() => _saving = true);
    HapticFeedback.mediumImpact();
    final err = await ref.read(policyProvider.notifier).savePolicy(_draft!);
    if (!mounted) return;
    setState(() => _saving = false);
    ScaffoldMessenger.of(context).showSnackBar(
      SnackBar(
        content: Text(err ?? 'Security policy saved'),
        backgroundColor: err == null ? AppColors.surfaceElevated : AppColors.highRisk,
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    final policyAsync = ref.watch(policyProvider);

    return Scaffold(
      appBar: AppBar(
        title: const Text('Security Policy'),
        actions: [
          TextButton(
            onPressed: (_draft == null || _saving) ? null : _save,
            child: Text(
              _saving ? 'Saving...' : 'Save',
              style: const TextStyle(color: AppColors.accent, fontWeight: FontWeight.w700),
            ),
          ),
        ],
      ),
      body: SafeArea(
        child: policyAsync.when(
          loading: () => ListView(
            padding: const EdgeInsets.all(20),
            children: const [
              SkeletonLoader(height: 120, radius: 16),
              SizedBox(height: 16),
              SkeletonLoader(height: 90, radius: 16),
            ],
          ),
          error: (err, _) => Center(
            child: Text('Failed to load policy: $err', style: const TextStyle(color: AppColors.highRisk)),
          ),
          data: (loaded) {
            _draft ??= loaded;
            final d = _draft!;
            final thresholdColor = d.threshold <= 25
                ? AppColors.safe
                : d.threshold < 50
                    ? AppColors.suspicious
                    : AppColors.highRisk;

            return ListView(
              padding: const EdgeInsets.fromLTRB(20, 16, 20, 32),
              children: [
                // Risk Threshold Slider
                Container(
                  padding: const EdgeInsets.all(16),
                  decoration: BoxDecoration(
                    color: AppColors.surface,
                    borderRadius: BorderRadius.circular(16),
                    border: Border.all(color: AppColors.border),
                  ),
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Row(
                        mainAxisAlignment: MainAxisAlignment.spaceBetween,
                        children: [
                          const Text(
                            'Risk Gate Threshold',
                            style: TextStyle(fontWeight: FontWeight.w700, fontSize: 15),
                          ),
                          Container(
                            padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 4),
                            decoration: BoxDecoration(
                              color: thresholdColor.withOpacity(0.15),
                              borderRadius: BorderRadius.circular(8),
                            ),
                            child: Text(
                              d.threshold.toStringAsFixed(0),
                              style: TextStyle(
                                color: thresholdColor,
                                fontWeight: FontWeight.w800,
                                fontFamily: 'monospace',
                                fontSize: 15,
                              ),
                            ),
                          ),
                        ],
                      ),
                      const SizedBox(height: 6),
                      const Text(
                        'Packages scoring >= threshold are blocked or queued for phone approval.',
                        style: TextStyle(color: AppColors.textMuted, fontSize: 12),
                      ),
                      Slider(
                        value: d.threshold.clamp(0, 100),
                        min: 5,
                        max: 80,
                        divisions: 15,
                        activeColor: thresholdColor,
                        inactiveColor: AppColors.border,
                        onChanged: (v) => setState(() => _draft = d.copyWith(threshold: v.roundToDouble())),
                      ),
                    ],
                  ),
                ),
                const SizedBox(height: 16),

                // Mode Switch: Strict vs Approval
                Container(
                  decoration: BoxDecoration(
                    color: AppColors.surface,
                    borderRadius: BorderRadius.circular(16),
                    border: Border.all(color: AppColors.border),
                  ),
                  child: Column(
                    children: [
                      SwitchListTile(
                        title: const Text('Interactive Approval Mode', style: TextStyle(fontWeight: FontWeight.w600)),
                        subtitle: Text(
                          d.mode == 'approval'
                              ? 'Scores threshold..59 ask your phone; >=60 always blocked'
                              : 'Strict mode: any score >= threshold blocks immediately',
                          style: const TextStyle(color: AppColors.textMuted, fontSize: 12),
                        ),
                        activeColor: AppColors.accent,
                        value: d.mode == 'approval',
                        onChanged: (val) => setState(
                          () => _draft = d.copyWith(mode: val ? 'approval' : 'strict'),
                        ),
                      ),
                      const Divider(color: AppColors.border, height: 1),
                      SwitchListTile(
                        title: const Text('Fail Closed on Network Outage', style: TextStyle(fontWeight: FontWeight.w600)),
                        subtitle: Text(
                          d.failMode == 'closed'
                              ? 'Block installs when PyPI/backend verification is unreachable'
                              : 'Fail open when upstream PyPI cannot be reached',
                          style: const TextStyle(color: AppColors.textMuted, fontSize: 12),
                        ),
                        activeColor: AppColors.accent,
                        value: d.failMode == 'closed',
                        onChanged: (val) => setState(
                          () => _draft = d.copyWith(failMode: val ? 'closed' : 'open'),
                        ),
                      ),
                    ],
                  ),
                ),
                const SizedBox(height: 16),

                // Max Session Duration
                Container(
                  padding: const EdgeInsets.all(16),
                  decoration: BoxDecoration(
                    color: AppColors.surface,
                    borderRadius: BorderRadius.circular(16),
                    border: Border.all(color: AppColors.border),
                  ),
                  child: Row(
                    mainAxisAlignment: MainAxisAlignment.spaceBetween,
                    children: [
                      const Expanded(
                        child: Column(
                          crossAxisAlignment: CrossAxisAlignment.start,
                          children: [
                            Text('Max Session Duration', style: TextStyle(fontWeight: FontWeight.w600, fontSize: 14)),
                            SizedBox(height: 2),
                            Text('Caps laptop install window length', style: TextStyle(color: AppColors.textMuted, fontSize: 11)),
                          ],
                        ),
                      ),
                      DropdownButton<String>(
                        value: d.maxSession,
                        dropdownColor: AppColors.surfaceElevated,
                        items: ['30m', '1h', '4h', '8h']
                            .map((s) => DropdownMenuItem(value: s, child: Text(s)))
                            .toList(),
                        onChanged: (val) {
                          if (val != null) setState(() => _draft = d.copyWith(maxSession: val));
                        },
                      ),
                    ],
                  ),
                ),
                const SizedBox(height: 16),

                // Allowlist Editor
                _PackageListCard(
                  title: 'Allowlist',
                  subtitle: 'Explicitly trusted packages (hard security rules still apply)',
                  packages: d.allowlist,
                  controller: _allowController,
                  accentColor: AppColors.safe,
                  onAdd: () => _addPackage(true),
                  onRemove: (pkg) => setState(
                    () => _draft = d.copyWith(allowlist: d.allowlist.where((p) => p != pkg).toList()),
                  ),
                ),
                const SizedBox(height: 16),

                // Denylist Editor
                _PackageListCard(
                  title: 'Denylist',
                  subtitle: 'Packages always blocked across all linked laptops',
                  packages: d.denylist,
                  controller: _denyController,
                  accentColor: AppColors.highRisk,
                  onAdd: () => _addPackage(false),
                  onRemove: (pkg) => setState(
                    () => _draft = d.copyWith(denylist: d.denylist.where((p) => p != pkg).toList()),
                  ),
                ),
                const SizedBox(height: 24),

                ElevatedButton.icon(
                  onPressed: _saving ? null : _save,
                  icon: const Icon(Icons.check),
                  label: Text(_saving ? 'Saving Policy...' : 'Save Security Policy', style: const TextStyle(fontWeight: FontWeight.w700)),
                  style: ElevatedButton.styleFrom(
                    backgroundColor: AppColors.accent,
                    foregroundColor: AppColors.background,
                    minimumSize: const Size.fromHeight(50),
                  ),
                ),
              ],
            );
          },
        ),
      ),
    );
  }
}

class _PackageListCard extends StatelessWidget {
  const _PackageListCard({
    required this.title,
    required this.subtitle,
    required this.packages,
    required this.controller,
    required this.accentColor,
    required this.onAdd,
    required this.onRemove,
  });

  final String title;
  final String subtitle;
  final List<String> packages;
  final TextEditingController controller;
  final Color accentColor;
  final VoidCallback onAdd;
  final ValueChanged<String> onRemove;

  @override
  Widget build(BuildContext context) {
    return Container(
      padding: const EdgeInsets.all(16),
      decoration: BoxDecoration(
        color: AppColors.surface,
        borderRadius: BorderRadius.circular(16),
        border: Border.all(color: AppColors.border),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Text(title, style: const TextStyle(fontWeight: FontWeight.w700, fontSize: 15)),
          const SizedBox(height: 2),
          Text(subtitle, style: const TextStyle(color: AppColors.textMuted, fontSize: 11)),
          const SizedBox(height: 10),
          Row(
            children: [
              Expanded(
                child: TextField(
                  controller: controller,
                  style: const TextStyle(fontSize: 13, fontFamily: 'monospace'),
                  decoration: InputDecoration(
                    hintText: 'package-name',
                    isDense: true,
                    filled: true,
                    fillColor: AppColors.background,
                    border: OutlineInputBorder(
                      borderRadius: BorderRadius.circular(10),
                      borderSide: const BorderSide(color: AppColors.border),
                    ),
                  ),
                  onSubmitted: (_) => onAdd(),
                ),
              ),
              const SizedBox(width: 8),
              ElevatedButton(
                onPressed: onAdd,
                style: ElevatedButton.styleFrom(
                  backgroundColor: accentColor.withOpacity(0.18),
                  foregroundColor: accentColor,
                ),
                child: const Text('Add'),
              ),
            ],
          ),
          if (packages.isNotEmpty) ...[
            const SizedBox(height: 10),
            Wrap(
              spacing: 8,
              runSpacing: 6,
              children: packages.map((pkg) {
                return Chip(
                  label: Text(pkg, style: const TextStyle(fontFamily: 'monospace', fontSize: 12)),
                  backgroundColor: AppColors.background,
                  side: BorderSide(color: accentColor.withOpacity(0.5)),
                  deleteIconColor: accentColor,
                  onDeleted: () => onRemove(pkg),
                );
              }).toList(),
            ),
          ],
        ],
      ),
    );
  }
}
