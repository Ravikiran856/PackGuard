import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:intl/intl.dart';

import '../../../core/theme/app_colors.dart';
import '../../../core/widgets/skeleton_loader.dart';
import '../application/devices_providers.dart';
import '../data/models/device_model.dart';
import 'widgets/link_laptop_dialog.dart';

class DevicesScreen extends ConsumerWidget {
  const DevicesScreen({super.key});

  IconData _osIcon(String os) {
    final lower = os.toLowerCase();
    if (lower.contains('darwin') || lower.contains('mac') || lower.contains('apple')) {
      return Icons.laptop_mac;
    }
    if (lower.contains('win')) {
      return Icons.laptop_windows;
    }
    if (lower.contains('linux')) {
      return Icons.terminal;
    }
    return Icons.laptop;
  }

  String _formatLastSeen(double timestamp) {
    if (timestamp <= 0) return 'Never';
    final dt = DateTime.fromMillisecondsSinceEpoch((timestamp * 1000).toInt());
    final diff = DateTime.now().difference(dt);
    if (diff.inMinutes < 1) return 'Just now';
    if (diff.inMinutes < 60) return '${diff.inMinutes}m ago';
    if (diff.inHours < 24) return '${diff.inHours}h ago';
    return DateFormat.yMMMd().format(dt);
  }

  void _confirmRevoke(BuildContext context, WidgetRef ref, DeviceModel device) {
    showDialog<void>(
      context: context,
      builder: (ctx) => AlertDialog(
        backgroundColor: AppColors.surface,
        shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(16)),
        title: Text('Revoke ${device.hostname}?'),
        content: const Text(
          'This laptop will immediately lose permission to query PackGuard for pip installs until linked again.',
          style: TextStyle(color: AppColors.textSecondary),
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(ctx),
            child: const Text('Cancel', style: TextStyle(color: AppColors.textMuted)),
          ),
          ElevatedButton(
            onPressed: () async {
              Navigator.pop(ctx);
              final err = await ref.read(devicesProvider.notifier).revokeDevice(device.id);
              if (context.mounted) {
                if (err == null) {
                  ScaffoldMessenger.of(context).showSnackBar(
                    SnackBar(
                      content: Text('Revoked ${device.hostname}'),
                      backgroundColor: AppColors.surfaceElevated,
                    ),
                  );
                } else {
                  ScaffoldMessenger.of(context).showSnackBar(
                    SnackBar(content: Text(err), backgroundColor: AppColors.highRisk),
                  );
                }
              }
            },
            style: ElevatedButton.styleFrom(
              backgroundColor: AppColors.highRisk,
              foregroundColor: Colors.white,
            ),
            child: const Text('Revoke'),
          ),
        ],
      ),
    );
  }

  void _showLinkDialog(BuildContext context) {
    showDialog<void>(
      context: context,
      builder: (_) => const LinkLaptopDialog(),
    );
  }

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final devicesState = ref.watch(devicesProvider);

    return Scaffold(
      appBar: AppBar(
        title: const Text('Linked Laptops'),
        actions: [
          IconButton(
            icon: const Icon(Icons.refresh, color: AppColors.accent),
            tooltip: 'Refresh devices',
            onPressed: () => ref.read(devicesProvider.notifier).refresh(),
          ),
        ],
      ),
      floatingActionButton: FloatingActionButton.extended(
        onPressed: () => _showLinkDialog(context),
        backgroundColor: AppColors.accent,
        foregroundColor: AppColors.background,
        icon: const Icon(Icons.add_link),
        label: const Text('Link a Laptop', style: TextStyle(fontWeight: FontWeight.w700)),
      ),
      body: SafeArea(
        child: devicesState.when(
          loading: () => ListView.separated(
            padding: const EdgeInsets.all(20),
            itemCount: 3,
            separatorBuilder: (_, __) => const SizedBox(height: 12),
            itemBuilder: (_, __) => const SkeletonLoader(height: 88, radius: 16),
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
                    'Failed to load devices: $err',
                    textAlign: TextAlign.center,
                    style: const TextStyle(color: AppColors.textSecondary),
                  ),
                  const SizedBox(height: 16),
                  ElevatedButton(
                    onPressed: () => ref.read(devicesProvider.notifier).refresh(),
                    style: ElevatedButton.styleFrom(backgroundColor: AppColors.accent),
                    child: const Text('Retry', style: TextStyle(color: AppColors.background)),
                  ),
                ],
              ),
            ),
          ),
          data: (devices) {
            if (devices.isEmpty) {
              return Center(
                child: Padding(
                  padding: const EdgeInsets.all(32),
                  child: Column(
                    mainAxisSize: MainAxisSize.min,
                    children: [
                      Container(
                        padding: const EdgeInsets.all(20),
                        decoration: BoxDecoration(
                          color: AppColors.surface,
                          shape: BoxShape.circle,
                          border: Border.all(color: AppColors.border),
                        ),
                        child: const Icon(Icons.laptop, size: 48, color: AppColors.textMuted),
                      ),
                      const SizedBox(height: 20),
                      const Text(
                        'No Laptops Linked',
                        style: TextStyle(
                          fontSize: 18,
                          fontWeight: FontWeight.w700,
                          color: AppColors.textPrimary,
                        ),
                      ),
                      const SizedBox(height: 8),
                      const Text(
                        'Run "packguard login" on your developer machine, then tap "Link a Laptop" below to enter the pairing code.',
                        textAlign: TextAlign.center,
                        style: TextStyle(color: AppColors.textSecondary, fontSize: 13, height: 1.4),
                      ),
                      const SizedBox(height: 24),
                      ElevatedButton.icon(
                        onPressed: () => _showLinkDialog(context),
                        style: ElevatedButton.styleFrom(
                          backgroundColor: AppColors.accent,
                          foregroundColor: AppColors.background,
                          padding: const EdgeInsets.symmetric(horizontal: 24, vertical: 14),
                          shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(12)),
                        ),
                        icon: const Icon(Icons.add_link),
                        label: const Text('Link a Laptop', style: TextStyle(fontWeight: FontWeight.w700)),
                      ),
                    ],
                  ),
                ),
              );
            }

            return RefreshIndicator(
              color: AppColors.accent,
              onRefresh: () => ref.read(devicesProvider.notifier).refresh(),
              child: ListView.separated(
                padding: const EdgeInsets.fromLTRB(20, 16, 20, 100),
                itemCount: devices.length,
                separatorBuilder: (_, __) => const SizedBox(height: 12),
                itemBuilder: (context, index) {
                  final dev = devices[index];
                  final isRevoked = dev.revoked;

                  return Container(
                    padding: const EdgeInsets.all(16),
                    decoration: BoxDecoration(
                      color: AppColors.surface,
                      borderRadius: BorderRadius.circular(16),
                      border: Border.all(
                        color: isRevoked ? AppColors.border : AppColors.accent.withOpacity(0.3),
                      ),
                    ),
                    child: Row(
                      children: [
                        Container(
                          padding: const EdgeInsets.all(12),
                          decoration: BoxDecoration(
                            color: AppColors.surfaceElevated,
                            borderRadius: BorderRadius.circular(12),
                            border: Border.all(
                              color: isRevoked ? AppColors.border : AppColors.accent.withOpacity(0.4),
                            ),
                          ),
                          child: Icon(
                            _osIcon(dev.os),
                            color: isRevoked ? AppColors.textMuted : AppColors.accent,
                            size: 26,
                          ),
                        ),
                        const SizedBox(width: 14),
                        Expanded(
                          child: Column(
                            crossAxisAlignment: CrossAxisAlignment.start,
                            children: [
                              Row(
                                children: [
                                  Expanded(
                                    child: Text(
                                      dev.hostname,
                                      style: TextStyle(
                                        fontSize: 16,
                                        fontWeight: FontWeight.w700,
                                        color: isRevoked ? AppColors.textMuted : AppColors.textPrimary,
                                        decoration: isRevoked ? TextDecoration.lineThrough : null,
                                      ),
                                    ),
                                  ),
                                  Container(
                                    padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 3),
                                    decoration: BoxDecoration(
                                      color: isRevoked
                                          ? AppColors.textMuted.withOpacity(0.12)
                                          : AppColors.safe.withOpacity(0.12),
                                      borderRadius: BorderRadius.circular(6),
                                      border: Border.all(
                                        color: isRevoked
                                            ? AppColors.textMuted.withOpacity(0.3)
                                            : AppColors.safe.withOpacity(0.4),
                                      ),
                                    ),
                                    child: Text(
                                      isRevoked ? 'REVOKED' : 'ACTIVE',
                                      style: TextStyle(
                                        fontSize: 10,
                                        fontWeight: FontWeight.w800,
                                        letterSpacing: 0.8,
                                        color: isRevoked ? AppColors.textMuted : AppColors.safe,
                                      ),
                                    ),
                                  ),
                                ],
                              ),
                              const SizedBox(height: 6),
                              Row(
                                children: [
                                  Text(
                                    dev.os.toUpperCase(),
                                    style: const TextStyle(
                                      color: AppColors.textMuted,
                                      fontSize: 11,
                                      fontWeight: FontWeight.w600,
                                    ),
                                  ),
                                  const Text(' · ', style: TextStyle(color: AppColors.textMuted)),
                                  Text(
                                    'Seen ${_formatLastSeen(dev.lastSeen)}',
                                    style: const TextStyle(color: AppColors.textMuted, fontSize: 11),
                                  ),
                                ],
                              ),
                            ],
                          ),
                        ),
                        if (!isRevoked) ...[
                          const SizedBox(width: 10),
                          IconButton(
                            icon: const Icon(Icons.delete_outline, color: AppColors.highRisk, size: 22),
                            tooltip: 'Revoke laptop',
                            onPressed: () => _confirmRevoke(context, ref, dev),
                          ),
                        ],
                      ],
                    ),
                  );
                },
              ),
            );
          },
        ),
      ),
    );
  }
}
