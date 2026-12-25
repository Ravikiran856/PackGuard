import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:go_router/go_router.dart';
import 'package:intl/intl.dart';

import '../../../core/session/session_provider.dart';
import '../../../core/theme/app_colors.dart';
import '../../../core/widgets/skeleton_loader.dart';
import '../../installs/application/installs_providers.dart';
import '../../installs/data/models/install_model.dart';
import '../../approvals/application/approvals_providers.dart';
import '../../approvals/presentation/widgets/pending_approvals_section.dart';
import '../../devices/application/devices_providers.dart';
import '../../sessions/application/sessions_providers.dart';
import '../../sessions/presentation/widgets/session_control_card.dart';
import '../../scan/application/scan_providers.dart';
import '../../scan/data/models/scan_models.dart';
import '../../scan/presentation/widgets/package_autocomplete_field.dart';
import '../application/dashboard_providers.dart';
import 'widgets/recent_scan_card.dart';
import 'widgets/risk_trend_chart.dart';

class DashboardScreen extends ConsumerWidget {
  const DashboardScreen({super.key});

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final session = ref.watch(sessionProvider);
    final history = ref.watch(dashboardHistoryProvider);
    final rescanAlerts = ref.watch(dashboardRescanAlertsProvider);
    final name = session.displayName ?? session.email?.split('@').first ?? 'analyst';
    final hour = DateTime.now().hour;
    final hello = hour < 12
        ? 'Good morning'
        : hour < 17
            ? 'Good afternoon'
            : 'Good evening';

    return SafeArea(
      child: RefreshIndicator(
        color: AppColors.accent,
        onRefresh: () async {
          ref.invalidate(dashboardHistoryProvider);
          ref.invalidate(dashboardRescanAlertsProvider);
          ref.invalidate(devicesProvider);
          ref.invalidate(activeSessionsProvider);
          ref.invalidate(pendingApprovalsProvider);
        },
        child: ListView(
          padding: const EdgeInsets.fromLTRB(20, 16, 20, 24),
          children: [
            Text('$hello, $name', style: Theme.of(context).textTheme.headlineMedium),
            const SizedBox(height: 4),
            Text(
              DateFormat.yMMMMEEEEd().format(DateTime.now()),
              style: const TextStyle(color: AppColors.textMuted),
            ),
            const SizedBox(height: 18),
            const SessionControlCard(),
            const SizedBox(height: 16),
            const PendingApprovalsSection(),
            PackageAutocompleteField(
              onSubmitted: (pkg) {
                ref.read(scanInputProvider.notifier).pickSuggestion(pkg);
                context.go('/scan');
              },
            ),
            const SizedBox(height: 20),

            // New CVE found in scanned packages summary card
            rescanAlerts.maybeWhen(
              data: (alerts) {
                if (alerts.isEmpty) return const SizedBox.shrink();
                final totalCves = alerts.fold<int>(0, (sum, a) => sum + a.knownVulnerabilities.length);
                return Padding(
                  padding: const EdgeInsets.only(bottom: 24),
                  child: Container(
                    padding: const EdgeInsets.all(16),
                    decoration: BoxDecoration(
                      color: AppColors.surface,
                      borderRadius: BorderRadius.circular(16),
                      border: Border.all(color: AppColors.highRisk.withOpacity(0.5), width: 1.4),
                      boxShadow: [
                        BoxShadow(
                          color: AppColors.highRisk.withOpacity(0.12),
                          blurRadius: 16,
                          offset: const Offset(0, 4),
                        ),
                      ],
                    ),
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Row(
                          children: [
                            Container(
                              padding: const EdgeInsets.all(8),
                              decoration: BoxDecoration(
                                color: AppColors.highRisk.withOpacity(0.15),
                                borderRadius: BorderRadius.circular(10),
                              ),
                              child: const Icon(Icons.shield_outlined, color: AppColors.highRisk, size: 22),
                            ),
                            const SizedBox(width: 12),
                            Expanded(
                              child: Column(
                                crossAxisAlignment: CrossAxisAlignment.start,
                                children: [
                                  const Text(
                                    'New CVE found in your scanned packages',
                                    style: TextStyle(
                                      color: AppColors.textPrimary,
                                      fontWeight: FontWeight.w700,
                                      fontSize: 14,
                                    ),
                                  ),
                                  const SizedBox(height: 2),
                                  Text(
                                    '$totalCves new ${totalCves == 1 ? "vulnerability" : "vulnerabilities"} across ${alerts.length} ${alerts.length == 1 ? "package" : "packages"} via OSV.dev',
                                    style: const TextStyle(
                                      color: AppColors.textMuted,
                                      fontSize: 11,
                                    ),
                                  ),
                                ],
                              ),
                            ),
                          ],
                        ),
                        const SizedBox(height: 12),
                        ...alerts.map((alert) {
                          return Container(
                            margin: const EdgeInsets.only(top: 8),
                            padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 10),
                            decoration: BoxDecoration(
                              color: AppColors.background,
                              borderRadius: BorderRadius.circular(10),
                              border: Border.all(color: AppColors.border),
                            ),
                            child: Row(
                              children: [
                                Expanded(
                                  child: Column(
                                    crossAxisAlignment: CrossAxisAlignment.start,
                                    children: [
                                      Row(
                                        children: [
                                          Text(
                                            alert.packageName,
                                            style: const TextStyle(
                                              color: AppColors.textPrimary,
                                              fontWeight: FontWeight.w700,
                                              fontSize: 13,
                                            ),
                                          ),
                                          const SizedBox(width: 6),
                                          Text(
                                            'v${alert.newVersion}',
                                            style: const TextStyle(
                                              color: AppColors.textMuted,
                                              fontSize: 11,
                                            ),
                                          ),
                                        ],
                                      ),
                                      const SizedBox(height: 6),
                                      Wrap(
                                        spacing: 6,
                                        runSpacing: 4,
                                        children: alert.knownVulnerabilities.take(3).map((cve) {
                                          return Container(
                                            padding: const EdgeInsets.symmetric(horizontal: 6, vertical: 2),
                                            decoration: BoxDecoration(
                                              color: AppColors.highRisk.withOpacity(0.12),
                                              borderRadius: BorderRadius.circular(4),
                                              border: Border.all(color: AppColors.highRisk.withOpacity(0.3)),
                                            ),
                                            child: Text(
                                              '${cve.cveId} · ${cve.severity}',
                                              style: const TextStyle(
                                                color: AppColors.highRisk,
                                                fontSize: 10,
                                                fontWeight: FontWeight.w600,
                                              ),
                                            ),
                                          );
                                        }).toList(),
                                      ),
                                    ],
                                  ),
                                ),
                                IconButton(
                                  icon: const Icon(Icons.radar, size: 20, color: AppColors.accent),
                                  tooltip: 'Re-audit package',
                                  onPressed: () {
                                    ref.read(scanInputProvider.notifier).pickSuggestion(alert.packageName);
                                    context.push('/scan/progress');
                                  },
                                ),
                              ],
                            ),
                          );
                        }),
                      ],
                    ),
                  ),
                );
              },
              orElse: () => const SizedBox.shrink(),
            ),
            Row(
              children: [
                Text('Recent scans', style: Theme.of(context).textTheme.titleLarge),
                const Spacer(),
                TextButton(
                  onPressed: () => context.go('/history'),
                  child: const Text('See all'),
                ),
              ],
            ),
            const SizedBox(height: 8),
            SizedBox(
              height: 128,
              child: history.when(
                loading: () => ListView.builder(
                  scrollDirection: Axis.horizontal,
                  itemCount: 3,
                  itemBuilder: (_, __) => const Padding(
                    padding: EdgeInsets.only(right: 12),
                    child: SkeletonLoader(height: 128, width: 180, radius: 16),
                  ),
                ),
                error: (e, _) => Text('$e', style: const TextStyle(color: AppColors.highRisk)),
                data: (items) {
                  if (items.isEmpty) {
                    return Container(
                      width: double.infinity,
                      padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 18),
                      decoration: BoxDecoration(
                        color: AppColors.surface,
                        borderRadius: BorderRadius.circular(16),
                        border: Border.all(color: AppColors.border),
                      ),
                      child: Row(
                        children: [
                          Container(
                            padding: const EdgeInsets.all(10),
                            decoration: BoxDecoration(
                              color: AppColors.accent.withOpacity( 0.1),
                              shape: BoxShape.circle,
                            ),
                            child: const Icon(Icons.radar, color: AppColors.accent, size: 22),
                          ),
                          const SizedBox(width: 14),
                          const Expanded(
                            child: Column(
                              crossAxisAlignment: CrossAxisAlignment.start,
                              mainAxisAlignment: MainAxisAlignment.center,
                              children: [
                                Text(
                                  'No scans yet',
                                  style: TextStyle(
                                    color: AppColors.textPrimary,
                                    fontWeight: FontWeight.w600,
                                    fontSize: 14,
                                  ),
                                ),
                                SizedBox(height: 2),
                                Text(
                                  'Search above or tap the Scan tab to analyze a package.',
                                  style: TextStyle(color: AppColors.textMuted, fontSize: 11),
                                ),
                              ],
                            ),
                          ),
                        ],
                      ),
                    );
                  }
                  return ListView.builder(
                    scrollDirection: Axis.horizontal,
                    itemCount: items.length,
                    itemBuilder: (_, i) => RecentScanCard(
                      item: items[i],
                      onTap: () => context.go('/history'),
                    ),
                  );
                },
              ),
            ),
            const SizedBox(height: 28),
            Text('Risk trend', style: Theme.of(context).textTheme.titleLarge),
            const SizedBox(height: 4),
            const Text(
              'Estimated score from last scans (safe 15 · suspicious 45 · high 82)',
              style: TextStyle(color: AppColors.textMuted, fontSize: 12),
            ),
            const SizedBox(height: 12),
            Container(
              padding: const EdgeInsets.fromLTRB(8, 16, 16, 8),
              decoration: BoxDecoration(
                color: AppColors.surface,
                borderRadius: BorderRadius.circular(16),
                border: Border.all(color: AppColors.border),
              ),
              child: history.when(
                loading: () => const SkeletonLoader(height: 160),
                error: (_, __) => const SizedBox(height: 160),
                data: (items) => RiskTrendChart(items: items),
              ),
            ),

            const SizedBox(height: 28),

            // --- Live Laptop Installs ---
            Row(
              children: [
                Text('Laptop installs', style: Theme.of(context).textTheme.titleLarge),
                const Spacer(),
                TextButton(
                  onPressed: () => context.push('/devices'),
                  child: const Text('Devices'),
                ),
              ],
            ),
            const SizedBox(height: 4),
            const Text(
              'Live install decisions from linked laptops',
              style: TextStyle(color: AppColors.textMuted, fontSize: 12),
            ),
            const SizedBox(height: 12),
            Consumer(
              builder: (context, ref, _) {
                final installsFeed = ref.watch(installsFeedProvider);
                return installsFeed.when(
                  loading: () => const SkeletonLoader(height: 100, radius: 14),
                  error: (err, _) => Container(
                    padding: const EdgeInsets.all(14),
                    decoration: BoxDecoration(
                      color: AppColors.surface,
                      borderRadius: BorderRadius.circular(14),
                      border: Border.all(color: AppColors.border),
                    ),
                    child: Text(
                      'Could not load install feed: $err',
                      style: const TextStyle(color: AppColors.textMuted, fontSize: 12),
                    ),
                  ),
                  data: (installs) {
                    if (installs.isEmpty) {
                      return Container(
                        width: double.infinity,
                        padding: const EdgeInsets.all(16),
                        decoration: BoxDecoration(
                          color: AppColors.surface,
                          borderRadius: BorderRadius.circular(14),
                          border: Border.all(color: AppColors.border),
                        ),
                        child: const Row(
                          children: [
                            Icon(Icons.laptop, color: AppColors.textMuted, size: 24),
                            SizedBox(width: 12),
                            Expanded(
                              child: Text(
                                'No install decisions yet. Link a laptop with packguard login to see activity here.',
                                style: TextStyle(color: AppColors.textMuted, fontSize: 12),
                              ),
                            ),
                          ],
                        ),
                      );
                    }
                    return Column(
                      children: installs.take(5).map((install) {
                        return _InstallRow(install: install);
                      }).toList(),
                    );
                  },
                );
              },
            ),
          ],
        ),
      ),
    );
  }
}

/// Compact install decision row for the dashboard feed.
class _InstallRow extends StatelessWidget {
  const _InstallRow({required this.install});
  final InstallAuditSummary install;

  String _timeAgo(double ts) {
    if (ts <= 0) return '';
    final dt = DateTime.fromMillisecondsSinceEpoch((ts * 1000).toInt());
    final diff = DateTime.now().difference(dt);
    if (diff.inMinutes < 1) return 'just now';
    if (diff.inMinutes < 60) return '${diff.inMinutes}m ago';
    if (diff.inHours < 24) return '${diff.inHours}h ago';
    return DateFormat.MMMd().format(dt);
  }

  @override
  Widget build(BuildContext context) {
    final isAllowed = install.allowed;
    final statusColor = isAllowed ? AppColors.safe : AppColors.highRisk;
    final pkgLabel = install.requestedPackages.isNotEmpty
        ? install.requestedPackages.join(', ')
        : '${install.itemsCount} packages';

    return Padding(
      padding: const EdgeInsets.only(bottom: 8),
      child: InkWell(
        borderRadius: BorderRadius.circular(14),
        onTap: () => context.push('/installs/${install.id}'),
        child: Container(
          padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 12),
          decoration: BoxDecoration(
            color: AppColors.surface,
            borderRadius: BorderRadius.circular(14),
            border: Border.all(color: AppColors.border),
          ),
          child: Row(
            children: [
              Icon(
                isAllowed ? Icons.check_circle_outline : Icons.block,
                color: statusColor,
                size: 22,
              ),
              const SizedBox(width: 12),
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text(
                      pkgLabel,
                      style: const TextStyle(
                        fontWeight: FontWeight.w700,
                        fontSize: 14,
                        fontFamily: 'monospace',
                        color: AppColors.textPrimary,
                      ),
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                    ),
                    const SizedBox(height: 2),
                    Text(
                      '${install.hostname} · ${_timeAgo(install.timestamp)}',
                      style: const TextStyle(color: AppColors.textMuted, fontSize: 11),
                    ),
                  ],
                ),
              ),
              const SizedBox(width: 8),
              Container(
                padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 3),
                decoration: BoxDecoration(
                  color: statusColor.withOpacity(0.12),
                  borderRadius: BorderRadius.circular(6),
                  border: Border.all(color: statusColor.withOpacity(0.4)),
                ),
                child: Text(
                  isAllowed ? 'ALLOWED' : 'BLOCKED',
                  style: TextStyle(
                    color: statusColor,
                    fontWeight: FontWeight.w800,
                    fontSize: 10,
                    letterSpacing: 0.6,
                  ),
                ),
              ),
              const SizedBox(width: 6),
              Text(
                install.overallScore.toStringAsFixed(0),
                style: TextStyle(
                  color: statusColor,
                  fontWeight: FontWeight.w700,
                  fontSize: 13,
                  fontFamily: 'monospace',
                ),
              ),
            ],
          ),
        ),
      ),
    );
  }
}
