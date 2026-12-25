import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:go_router/go_router.dart';
import 'package:intl/intl.dart';

import '../../../core/theme/app_colors.dart';
import '../../../core/widgets/risk_badge.dart';
import '../../../core/widgets/skeleton_loader.dart';
import '../../../shared_models/risk_level.dart';
import '../../devices/application/devices_providers.dart';
import '../../scan/application/scan_providers.dart';
import '../../scan/data/models/scan_models.dart';
import '../application/history_notifier.dart';
import '../data/audit_repository.dart';

/// Full Scan History Screen with Filters, Infinite Scrolling, and Offline Caching
///
/// VIVA ARCHITECTURE EXPLANATION:
/// 1. Dual Data Sources: Uses online REST `/scan/history` when connected, and gracefully
///    degrades to SharedPreferences local cache when offline, displaying an offline banner.
/// 2. Reactive Filters: Client/server coordinated filtering for Safe / Suspicious / High Risk.
/// 3. Hero Transitions & Haptics: Tapping items transitions seamlessly into the Results Screen.
class ScanHistoryScreen extends ConsumerStatefulWidget {
  const ScanHistoryScreen({super.key});

  @override
  ConsumerState<ScanHistoryScreen> createState() => _ScanHistoryScreenState();
}

class _ScanHistoryScreenState extends ConsumerState<ScanHistoryScreen> {
  final ScrollController _scrollController = ScrollController();
  bool _showAuditView = false;
  final TextEditingController _pkgFilterCtrl = TextEditingController();

  @override
  void initState() {
    super.initState();
    _scrollController.addListener(_onScroll);
  }

  @override
  void dispose() {
    _scrollController.dispose();
    _pkgFilterCtrl.dispose();
    super.dispose();
  }

  void _onScroll() {
    if (_scrollController.position.pixels >=
        _scrollController.position.maxScrollExtent - 200) {
      ref.read(historyNotifierProvider.notifier).loadHistory();
    }
  }

  void _openResult(HistoryItem item) {
    final level = RiskLevel.fromApi(item.overallRiskLevel);
    if (level == RiskLevel.highRisk) {
      HapticFeedback.heavyImpact();
    } else {
      HapticFeedback.selectionClick();
    }

    // Populate lastScanResultProvider so Results screen renders this item immediately
    ref.read(lastScanResultProvider.notifier).state = ScanResult(
      packageName: item.displayName,
      packageVersion: item.type == 'requirements_file' ? '${item.packageCount} pkgs' : '1.0.0',
      riskScore: item.overallRiskScore ?? level.estimatedScore,
      riskLabel: item.overallRiskLevel ?? 'unknown',
      explanation: [
        'Audit record loaded from historical analysis logs.',
        'Initial scan conducted on ${item.createdAt}.',
      ],
      dependencyTree: [],
      timestamp: item.createdAt,
      scanId: item.scanId,
    );

    context.push('/scan/results');
  }

  @override
  Widget build(BuildContext context) {
    final history = ref.watch(historyNotifierProvider);
    final notifier = ref.read(historyNotifierProvider.notifier);

    return Scaffold(
      appBar: AppBar(
        title: Text(_showAuditView ? 'Audit History' : 'Scan History'),
        actions: [
          IconButton(
            icon: const Icon(Icons.refresh),
            tooltip: 'Refresh',
            onPressed: () {
              if (_showAuditView) {
                ref.invalidate(auditEntriesProvider);
              } else {
                notifier.loadHistory(refresh: true);
              }
            },
          ),
        ],
      ),
      body: SafeArea(
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Padding(
              padding: const EdgeInsets.fromLTRB(16, 10, 16, 4),
              child: SegmentedButton<bool>(
                segments: const [
                  ButtonSegment(value: false, label: Text('Package Scans'), icon: Icon(Icons.radar, size: 16)),
                  ButtonSegment(value: true, label: Text('Security Audit'), icon: Icon(Icons.policy_outlined, size: 16)),
                ],
                selected: {_showAuditView},
                onSelectionChanged: (s) => setState(() => _showAuditView = s.first),
              ),
            ),
            if (_showAuditView)
              Expanded(child: _AuditLogTab(pkgFilterCtrl: _pkgFilterCtrl))
            else ...[
              // Offline Warning Banner
            if (history.isOffline)
              Container(
                width: double.infinity,
                padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 8),
                color: AppColors.suspicious.withOpacity( 0.15),
                child: const Row(
                  children: [
                    Icon(Icons.cloud_off, size: 16, color: AppColors.suspicious),
                    SizedBox(width: 8),
                    Expanded(
                      child: Text(
                        'Showing offline cached scans (Network unavailable)',
                        style: TextStyle(color: AppColors.suspicious, fontSize: 12, fontWeight: FontWeight.w600),
                      ),
                    ),
                  ],
                ),
              ),

            // Filter Chips Bar
            Container(
              padding: const EdgeInsets.fromLTRB(16, 12, 16, 12),
              child: SingleChildScrollView(
                scrollDirection: Axis.horizontal,
                child: Row(
                  children: [
                    _filterChip('all', 'All Scans', history.activeFilter, notifier.setFilter),
                    const SizedBox(width: 8),
                    _filterChip('safe', 'Safe', history.activeFilter, notifier.setFilter, color: AppColors.safe),
                    const SizedBox(width: 8),
                    _filterChip('suspicious', 'Suspicious', history.activeFilter, notifier.setFilter, color: AppColors.suspicious),
                    const SizedBox(width: 8),
                    _filterChip('high_risk', 'High Risk', history.activeFilter, notifier.setFilter, color: AppColors.highRisk),
                  ],
                ),
              ),
            ),

            // List of Scans
            Expanded(
              child: RefreshIndicator(
                color: AppColors.accent,
                onRefresh: () => notifier.loadHistory(refresh: true),
                child: history.isLoading && history.items.isEmpty
                    ? ListView.builder(
                        padding: const EdgeInsets.all(16),
                        itemCount: 5,
                        itemBuilder: (_, __) => const Padding(
                          padding: EdgeInsets.only(bottom: 12),
                          child: SkeletonLoader(height: 76, radius: 14),
                        ),
                      )
                    : history.items.isEmpty
                        ? Center(
                            child: Padding(
                              padding: const EdgeInsets.symmetric(horizontal: 24),
                              child: Column(
                                mainAxisSize: MainAxisSize.min,
                                children: [
                                  Icon(
                                    history.error != null
                                        ? Icons.error_outline
                                        : Icons.history_toggle_off,
                                    size: 48,
                                    color: history.error != null
                                        ? AppColors.highRisk
                                        : AppColors.textMuted,
                                  ),
                                  const SizedBox(height: 12),
                                  Text(
                                    history.error ??
                                        (history.activeFilter == 'all'
                                            ? 'No scan records found.'
                                            : 'No "${history.activeFilter}" scans found.'),
                                    textAlign: TextAlign.center,
                                    style: TextStyle(
                                      color: history.error != null
                                          ? AppColors.highRisk
                                          : AppColors.textMuted,
                                    ),
                                  ),
                                  if (history.error != null) ...[
                                    const SizedBox(height: 12),
                                    OutlinedButton.icon(
                                      onPressed: () =>
                                          notifier.loadHistory(refresh: true),
                                      icon: const Icon(Icons.refresh, size: 18),
                                      label: const Text('Retry'),
                                    ),
                                  ],
                                ],
                              ),
                            ),
                          )
                        : ListView.builder(
                            controller: _scrollController,
                            padding: const EdgeInsets.fromLTRB(16, 4, 16, 24),
                            itemCount: history.items.length + (history.hasMore ? 1 : 0),
                            itemBuilder: (context, i) {
                              if (i == history.items.length) {
                                return const Center(
                                  child: Padding(
                                    padding: EdgeInsets.symmetric(vertical: 16),
                                    child: CircularProgressIndicator(color: AppColors.accent, strokeWidth: 2),
                                  ),
                                );
                              }

                              final item = history.items[i];
                              final isFile = item.type == 'requirements_file';
                              final riskLevel = RiskLevel.fromApi(item.overallRiskLevel);

                              DateTime? when;
                              try {
                                when = DateTime.tryParse(item.createdAt);
                              } catch (_) {}
                              final stamp = when == null
                                  ? item.createdAt
                                  : DateFormat.yMMMd().add_jm().format(when.toLocal());

                              return Container(
                                margin: const EdgeInsets.only(bottom: 10),
                                decoration: BoxDecoration(
                                  color: AppColors.surface,
                                  borderRadius: BorderRadius.circular(14),
                                  border: Border.all(color: AppColors.border),
                                ),
                                child: Material(
                                  color: Colors.transparent,
                                  child: InkWell(
                                    borderRadius: BorderRadius.circular(14),
                                    onTap: () => _openResult(item),
                                    child: Padding(
                                      padding: const EdgeInsets.all(14),
                                      child: Row(
                                        children: [
                                          Container(
                                            padding: const EdgeInsets.all(10),
                                            decoration: BoxDecoration(
                                              color: AppColors.surfaceElevated,
                                              shape: BoxShape.circle,
                                            ),
                                            child: Icon(
                                              isFile ? Icons.description_outlined : Icons.inventory_2_outlined,
                                              color: AppColors.accent,
                                              size: 20,
                                            ),
                                          ),
                                          const SizedBox(width: 14),
                                          Expanded(
                                            child: Column(
                                              crossAxisAlignment: CrossAxisAlignment.start,
                                              children: [
                                                Hero(
                                                  tag: 'pkg-${item.scanId}',
                                                  child: Material(
                                                    color: Colors.transparent,
                                                    child: Text(
                                                      item.displayName,
                                                      maxLines: 1,
                                                      overflow: TextOverflow.ellipsis,
                                                      style: const TextStyle(
                                                        color: AppColors.textPrimary,
                                                        fontWeight: FontWeight.w600,
                                                        fontSize: 15,
                                                      ),
                                                    ),
                                                  ),
                                                ),
                                                const SizedBox(height: 3),
                                                Text(
                                                  stamp,
                                                  style: const TextStyle(
                                                    color: AppColors.textMuted,
                                                    fontSize: 12,
                                                  ),
                                                ),
                                              ],
                                            ),
                                          ),
                                          const SizedBox(width: 10),
                                          RiskBadge(level: riskLevel, compact: true),
                                          const SizedBox(width: 6),
                                          const Icon(Icons.chevron_right, size: 18, color: AppColors.textMuted),
                                        ],
                                      ),
                                    ),
                                  ),
                                ),
                              );
                            },
                          ),
              ),
            ),
            ],
          ],
        ),
      ),
    );
  }

  Widget _filterChip(
    String filterKey,
    String label,
    String activeFilter,
    ValueChanged<String> onSelected, {
    Color? color,
  }) {
    final isSelected = activeFilter == filterKey;
    final chipColor = color ?? AppColors.accent;

    return GestureDetector(
      onTap: () => onSelected(filterKey),
      child: AnimatedContainer(
        duration: const Duration(milliseconds: 180),
        padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 7),
        decoration: BoxDecoration(
          color: isSelected ? chipColor.withOpacity( 0.16) : AppColors.surface,
          borderRadius: BorderRadius.circular(20),
          border: Border.all(
            color: isSelected ? chipColor : AppColors.border,
            width: isSelected ? 1.4 : 1.0,
          ),
        ),
        child: Text(
          label,
          style: TextStyle(
            color: isSelected ? chipColor : AppColors.textSecondary,
            fontSize: 12,
            fontWeight: isSelected ? FontWeight.w700 : FontWeight.w500,
          ),
        ),
      ),
    );
  }
}

class _AuditLogTab extends ConsumerWidget {
  const _AuditLogTab({required this.pkgFilterCtrl});
  final TextEditingController pkgFilterCtrl;

  Color _verdictColor(String? verdict, String eventType) {
    final v = (verdict ?? '').toUpperCase();
    if (eventType == 'force_override') return AppColors.suspicious;
    if (v == 'BLOCK' || v == 'REVOKED') return AppColors.highRisk;
    if (v == 'ALLOW') return AppColors.safe;
    if (v == 'PENDING_APPROVAL') return AppColors.suspicious;
    return AppColors.accent;
  }

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final filter = ref.watch(auditFilterProvider);
    final entriesAsync = ref.watch(auditEntriesProvider);
    final devices = ref.watch(devicesProvider).valueOrNull ?? [];

    return Column(
      children: [
        // Filters by Laptop, Package, Verdict
        Padding(
          padding: const EdgeInsets.fromLTRB(16, 8, 16, 8),
          child: Column(
            children: [
              Row(
                children: [
                  Expanded(
                    child: TextField(
                      controller: pkgFilterCtrl,
                      style: const TextStyle(fontSize: 13),
                      decoration: InputDecoration(
                        hintText: 'Filter package...',
                        prefixIcon: const Icon(Icons.search, size: 18),
                        isDense: true,
                        filled: true,
                        fillColor: AppColors.surface,
                        border: OutlineInputBorder(
                          borderRadius: BorderRadius.circular(12),
                          borderSide: const BorderSide(color: AppColors.border),
                        ),
                      ),
                      onChanged: (val) => ref.read(auditFilterProvider.notifier).state =
                          filter.copyWith(packageQuery: val),
                    ),
                  ),
                  const SizedBox(width: 8),
                  DropdownButton<String?>(
                    value: filter.agentId,
                    hint: const Text('All laptops', style: TextStyle(fontSize: 12)),
                    dropdownColor: AppColors.surfaceElevated,
                    items: [
                      const DropdownMenuItem<String?>(
                        value: null,
                        child: Text('All laptops', style: TextStyle(fontSize: 12)),
                      ),
                      ...devices.map((d) => DropdownMenuItem<String?>(
                            value: d.id,
                            child: Text(d.hostname, style: const TextStyle(fontSize: 12)),
                          )),
                    ],
                    onChanged: (val) => ref.read(auditFilterProvider.notifier).state =
                        val == null
                            ? filter.copyWith(clearAgent: true)
                            : filter.copyWith(agentId: val),
                  ),
                ],
              ),
              const SizedBox(height: 8),
              SingleChildScrollView(
                scrollDirection: Axis.horizontal,
                child: Row(
                  children: [null, 'ALLOW', 'BLOCK', 'REVOKED', 'ENDED'].map((v) {
                    final selected = filter.verdict == v;
                    return Padding(
                      padding: const EdgeInsets.only(right: 8),
                      child: ChoiceChip(
                        label: Text(v ?? 'All verdicts'),
                        selected: selected,
                        onSelected: (_) => ref.read(auditFilterProvider.notifier).state =
                            v == null
                                ? filter.copyWith(clearVerdict: true)
                                : filter.copyWith(verdict: v),
                      ),
                    );
                  }).toList(),
                ),
              ),
            ],
          ),
        ),
        Expanded(
          child: entriesAsync.when(
            loading: () => const Center(child: CircularProgressIndicator(color: AppColors.accent)),
            error: (err, _) => Center(
              child: Text('Audit load error: $err', style: const TextStyle(color: AppColors.highRisk)),
            ),
            data: (entries) {
              if (entries.isEmpty) {
                return const Center(
                  child: Text('No audit entries match filters.', style: TextStyle(color: AppColors.textMuted)),
                );
              }
              return RefreshIndicator(
                color: AppColors.accent,
                onRefresh: () async => ref.invalidate(auditEntriesProvider),
                child: ListView.builder(
                  padding: const EdgeInsets.fromLTRB(16, 4, 16, 24),
                  itemCount: entries.length,
                  itemBuilder: (_, i) {
                    final e = entries[i];
                    final c = _verdictColor(e.verdict, e.eventType);
                    final when = DateTime.tryParse(e.timestamp);
                    final stamp = when != null
                        ? DateFormat.MMMd().add_jm().format(when.toLocal())
                        : e.timestamp;
                    final title = e.packageName != null
                        ? '${e.packageName}${e.version != null ? "==${e.version}" : ""}'
                        : e.eventType.replaceAll('_', ' ').toUpperCase();

                    return Container(
                      margin: const EdgeInsets.only(bottom: 10),
                      padding: const EdgeInsets.all(14),
                      decoration: BoxDecoration(
                        color: AppColors.surface,
                        borderRadius: BorderRadius.circular(14),
                        border: Border.all(color: AppColors.border),
                      ),
                      child: Row(
                        children: [
                          Container(
                            width: 10,
                            height: 10,
                            decoration: BoxDecoration(color: c, shape: BoxShape.circle),
                          ),
                          const SizedBox(width: 12),
                          Expanded(
                            child: Column(
                              crossAxisAlignment: CrossAxisAlignment.start,
                              children: [
                                Text(
                                  title,
                                  style: const TextStyle(
                                    color: AppColors.textPrimary,
                                    fontWeight: FontWeight.w700,
                                    fontFamily: 'monospace',
                                    fontSize: 13,
                                  ),
                                ),
                                const SizedBox(height: 2),
                                Text(
                                  '${e.eventType} · ${e.hostname ?? "phone"} · $stamp',
                                  style: const TextStyle(color: AppColors.textMuted, fontSize: 11),
                                ),
                              ],
                            ),
                          ),
                          if (e.verdict != null)
                            Container(
                              padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 3),
                              decoration: BoxDecoration(
                                color: c.withOpacity(0.14),
                                borderRadius: BorderRadius.circular(6),
                              ),
                              child: Text(
                                e.verdict!,
                                style: TextStyle(color: c, fontWeight: FontWeight.w700, fontSize: 10),
                              ),
                            ),
                        ],
                      ),
                    );
                  },
                ),
              );
            },
          ),
        ),
      ],
    );
  }
}
