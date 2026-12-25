import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:go_router/go_router.dart';
import 'package:intl/intl.dart';

import '../../../core/theme/app_colors.dart';
import '../../../core/widgets/skeleton_loader.dart';
import '../../results/presentation/widgets/expandable_reason_card.dart';
import '../../results/presentation/widgets/risk_gauge.dart';
import '../application/installs_providers.dart';
import '../data/models/install_model.dart';

class InstallDetailScreen extends ConsumerWidget {
  const InstallDetailScreen({
    super.key,
    required this.installId,
  });

  final String installId;

  String _formatTime(double timestamp) {
    if (timestamp <= 0) return '';
    final dt = DateTime.fromMillisecondsSinceEpoch((timestamp * 1000).toInt());
    return DateFormat.yMMMd().add_jms().format(dt);
  }

  Color _scoreColor(double score) {
    if (score < 30) return AppColors.safe;
    if (score < 70) return AppColors.suspicious;
    return AppColors.highRisk;
  }

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final detailAsync = ref.watch(installDetailProvider(installId));

    return Scaffold(
      appBar: AppBar(
        title: const Text('Install Decision'),
        actions: [
          IconButton(
            icon: const Icon(Icons.refresh, color: AppColors.accent),
            tooltip: 'Refresh',
            onPressed: () => ref.invalidate(installDetailProvider(installId)),
          ),
        ],
      ),
      body: SafeArea(
        child: detailAsync.when(
          loading: () => const Padding(
            padding: EdgeInsets.all(20),
            child: Column(
              children: [
                SkeletonLoader(height: 180, radius: 16),
                SizedBox(height: 20),
                SkeletonLoader(height: 300, radius: 16),
              ],
            ),
          ),
          error: (err, _) => Center(
            child: Padding(
              padding: const EdgeInsets.all(24),
              child: Column(
                mainAxisSize: MainAxisSize.min,
                children: [
                  const Icon(Icons.error_outline, size: 48, color: AppColors.highRisk),
                  const SizedBox(height: 12),
                  Text(
                    'Failed to load install details: $err',
                    textAlign: TextAlign.center,
                    style: const TextStyle(color: AppColors.textSecondary),
                  ),
                ],
              ),
            ),
          ),
          data: (detail) {
            final isAllowed = detail.allowed;
            final bannerColor = isAllowed ? AppColors.safe : AppColors.highRisk;
            final primaryPackage = detail.requestedPackages.isNotEmpty
                ? detail.requestedPackages.first
                : (detail.items.isNotEmpty ? detail.items.first.package : 'Package');

            return ListView(
              padding: const EdgeInsets.fromLTRB(20, 16, 20, 32),
              children: [
                // Top Status Banner
                Container(
                  padding: const EdgeInsets.all(18),
                  decoration: BoxDecoration(
                    color: AppColors.surface,
                    borderRadius: BorderRadius.circular(16),
                    border: Border.all(color: bannerColor.withOpacity(0.5), width: 1.5),
                    boxShadow: [
                      BoxShadow(
                        color: bannerColor.withOpacity(0.12),
                        blurRadius: 16,
                        offset: const Offset(0, 4),
                      ),
                    ],
                  ),
                  child: Column(
                    children: [
                      Row(
                        children: [
                          Container(
                            padding: const EdgeInsets.all(10),
                            decoration: BoxDecoration(
                              color: bannerColor.withOpacity(0.15),
                              shape: BoxShape.circle,
                            ),
                            child: Icon(
                              isAllowed ? Icons.verified_user : Icons.gpp_bad,
                              color: bannerColor,
                              size: 28,
                            ),
                          ),
                          const SizedBox(width: 14),
                          Expanded(
                            child: Column(
                              crossAxisAlignment: CrossAxisAlignment.start,
                              children: [
                                Row(
                                  children: [
                                    Container(
                                      padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 4),
                                      decoration: BoxDecoration(
                                        color: bannerColor.withOpacity(0.15),
                                        borderRadius: BorderRadius.circular(8),
                                        border: Border.all(color: bannerColor.withOpacity(0.4)),
                                      ),
                                      child: Text(
                                        isAllowed ? 'ALLOWED' : 'BLOCKED',
                                        style: TextStyle(
                                          color: bannerColor,
                                          fontWeight: FontWeight.w800,
                                          letterSpacing: 1.1,
                                          fontSize: 12,
                                        ),
                                      ),
                                    ),
                                    const Spacer(),
                                    Text(
                                      'Gate Threshold: ${detail.threshold.toStringAsFixed(0)}',
                                      style: const TextStyle(
                                        color: AppColors.textMuted,
                                        fontSize: 12,
                                        fontFamily: 'monospace',
                                      ),
                                    ),
                                  ],
                                ),
                                const SizedBox(height: 8),
                                Text(
                                  detail.requestedPackages.join(', '),
                                  style: const TextStyle(
                                    fontSize: 18,
                                    fontWeight: FontWeight.w700,
                                    color: AppColors.textPrimary,
                                    fontFamily: 'monospace',
                                  ),
                                ),
                                const SizedBox(height: 2),
                                Text(
                                  'Laptop: ${detail.hostname} · ${_formatTime(detail.timestamp)}',
                                  style: const TextStyle(color: AppColors.textMuted, fontSize: 11),
                                ),
                              ],
                            ),
                          ),
                        ],
                      ),
                      const SizedBox(height: 16),
                      Center(
                        child: RiskGauge(
                          score: detail.maxScore,
                          size: 180,
                        ),
                      ),
                      const SizedBox(height: 12),
                      Row(
                        mainAxisAlignment: MainAxisAlignment.center,
                        children: [
                          OutlinedButton.icon(
                            onPressed: () => context.push('/scan/graph/$primaryPackage'),
                            icon: const Icon(Icons.hub_outlined, size: 16),
                            label: const Text('View graph'),
                            style: OutlinedButton.styleFrom(
                              foregroundColor: AppColors.accent,
                              side: const BorderSide(color: AppColors.border),
                            ),
                          ),
                          const SizedBox(width: 12),
                          ElevatedButton.icon(
                            onPressed: () => context.go('/scan'),
                            icon: const Icon(Icons.radar, size: 16),
                            label: const Text('Scan again'),
                            style: ElevatedButton.styleFrom(
                              backgroundColor: AppColors.surfaceElevated,
                              foregroundColor: AppColors.textPrimary,
                            ),
                          ),
                        ],
                      ),
                    ],
                  ),
                ),

                const SizedBox(height: 28),

                // Dependency breakdown section
                Text(
                  'RESOLVED DEPENDENCIES (${detail.items.length})',
                  style: const TextStyle(
                    color: AppColors.textMuted,
                    fontSize: 11,
                    fontWeight: FontWeight.w700,
                    letterSpacing: 1.1,
                  ),
                ),
                const SizedBox(height: 12),

                ...detail.items.map((item) {
                  final itemAllowed = item.verdict == 'ALLOW';
                  final itemColor = _scoreColor(item.score);

                  return Container(
                    margin: const EdgeInsets.only(bottom: 12),
                    decoration: BoxDecoration(
                      color: AppColors.surface,
                      borderRadius: BorderRadius.circular(14),
                      border: Border.all(
                        color: itemAllowed ? AppColors.border : AppColors.highRisk.withOpacity(0.5),
                      ),
                    ),
                    child: Theme(
                      data: Theme.of(context).copyWith(dividerColor: Colors.transparent),
                      child: ExpansionTile(
                        tilePadding: const EdgeInsets.symmetric(horizontal: 16, vertical: 8),
                        childrenPadding: const EdgeInsets.fromLTRB(16, 0, 16, 16),
                        leading: Container(
                          width: 40,
                          height: 40,
                          alignment: Alignment.center,
                          decoration: BoxDecoration(
                            color: itemColor.withOpacity(0.12),
                            shape: BoxShape.circle,
                            border: Border.all(color: itemColor.withOpacity(0.4)),
                          ),
                          child: Text(
                            item.score.toStringAsFixed(0),
                            style: TextStyle(
                              color: itemColor,
                              fontWeight: FontWeight.w800,
                              fontSize: 13,
                              fontFamily: 'monospace',
                            ),
                          ),
                        ),
                        title: Row(
                          children: [
                            Expanded(
                              child: Text(
                                item.package,
                                style: const TextStyle(
                                  fontWeight: FontWeight.w700,
                                  fontSize: 15,
                                  fontFamily: 'monospace',
                                  color: AppColors.textPrimary,
                                ),
                              ),
                            ),
                            Container(
                              padding: const EdgeInsets.symmetric(horizontal: 6, vertical: 2),
                              decoration: BoxDecoration(
                                color: (itemAllowed ? AppColors.safe : AppColors.highRisk).withOpacity(0.12),
                                borderRadius: BorderRadius.circular(4),
                              ),
                              child: Text(
                                item.verdict,
                                style: TextStyle(
                                  fontSize: 10,
                                  fontWeight: FontWeight.w800,
                                  color: itemAllowed ? AppColors.safe : AppColors.highRisk,
                                ),
                              ),
                            ),
                          ],
                        ),
                        subtitle: Padding(
                          padding: const EdgeInsets.only(top: 4),
                          child: Text(
                            'v${item.version} · SHA: ${item.sha256.length >= 10 ? item.sha256.substring(0, 10) : item.sha256}…',
                            style: const TextStyle(color: AppColors.textMuted, fontSize: 11),
                          ),
                        ),
                        children: [
                          const Divider(color: AppColors.border),
                          const SizedBox(height: 8),
                          if (item.cves.isNotEmpty) ...[
                            Align(
                              alignment: Alignment.centerLeft,
                              child: Text(
                                'Vulnerabilities: ${item.cves.join(", ")}',
                                style: const TextStyle(color: AppColors.highRisk, fontSize: 12, fontWeight: FontWeight.w600),
                              ),
                            ),
                            const SizedBox(height: 8),
                          ],
                          if (item.reasons.isNotEmpty) ...[
                            ...item.reasons.asMap().entries.map(
                                  (e) => ExpandableReasonCard(
                                    reason: e.value,
                                    index: e.key,
                                  ),
                                ),
                          ] else ...[
                            const Align(
                              alignment: Alignment.centerLeft,
                              child: Text(
                                'No security anomalies detected for this package release.',
                                style: TextStyle(color: AppColors.textMuted, fontSize: 12),
                              ),
                            ),
                          ],
                        ],
                      ),
                    ),
                  );
                }),
              ],
            );
          },
        ),
      ),
    );
  }
}
