import 'dart:async';
import 'dart:math' as math;

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../../../../core/network/api_result.dart';
import '../../../../core/theme/app_colors.dart';
import '../../application/approvals_providers.dart';
import '../../data/approvals_repository.dart';
import '../../data/models/approval_model.dart';

/// Opens the interactive Approval Sheet (triggered from notification or Home pending card).
Future<void> showApprovalSheet(
  BuildContext context, {
  PendingApprovalModel? approval,
  String? approvalId,
}) {
  return showModalBottomSheet<void>(
    context: context,
    isScrollControlled: true,
    backgroundColor: AppColors.surface,
    shape: const RoundedRectangleBorder(
      borderRadius: BorderRadius.vertical(top: Radius.circular(24)),
    ),
    builder: (_) => DraggableScrollableSheet(
      initialChildSize: 0.78,
      minChildSize: 0.5,
      maxChildSize: 0.94,
      expand: false,
      builder: (_, scrollController) => ApprovalSheet(
        scrollController: scrollController,
        initialApproval: approval,
        approvalId: approvalId ?? approval?.approvalId ?? '',
      ),
    ),
  );
}

class ApprovalSheet extends ConsumerStatefulWidget {
  const ApprovalSheet({
    super.key,
    required this.scrollController,
    required this.approvalId,
    this.initialApproval,
  });

  final ScrollController scrollController;
  final String approvalId;
  final PendingApprovalModel? initialApproval;

  @override
  ConsumerState<ApprovalSheet> createState() => _ApprovalSheetState();
}

class _ApprovalSheetState extends ConsumerState<ApprovalSheet> {
  PendingApprovalModel? _approval;
  bool _loading = false;
  bool _submitting = false;
  String? _error;
  Timer? _tickTimer;

  @override
  void initState() {
    super.initState();
    _approval = widget.initialApproval;
    if (_approval == null && widget.approvalId.isNotEmpty) {
      _fetchLatest();
    }
    _tickTimer = Timer.periodic(const Duration(seconds: 1), (_) {
      if (mounted) setState(() {});
    });
  }

  @override
  void dispose() {
    _tickTimer?.cancel();
    super.dispose();
  }

  Future<void> _fetchLatest() async {
    setState(() {
      _loading = true;
      _error = null;
    });
    final res = await ref.read(approvalsRepositoryProvider).getApproval(widget.approvalId);
    if (!mounted) return;
    setState(() {
      _loading = false;
      if (res is ApiSuccess<PendingApprovalModel>) {
        _approval = res.data;
      } else if (res is ApiFailure<PendingApprovalModel>) {
        _error = res.message;
      }
    });
  }

  String _fmtRemaining(Duration d) {
    final m = d.inMinutes.toString().padLeft(1, '0');
    final s = (d.inSeconds % 60).toString().padLeft(2, '0');
    return '$m:$s';
  }

  Future<void> _decide(bool approve) async {
    final item = _approval;
    if (item == null || _submitting) return;
    setState(() => _submitting = true);
    HapticFeedback.mediumImpact();

    final err = await ref.read(pendingApprovalsProvider.notifier).submitDecision(
          approvalId: item.approvalId,
          approve: approve,
        );

    if (!mounted) return;
    setState(() => _submitting = false);
    if (err == null) {
      Navigator.of(context).pop();
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(
          content: Text(
            approve
                ? 'Approved ${item.name}==${item.version}'
                : 'Denied ${item.name}==${item.version}',
          ),
          backgroundColor: approve ? AppColors.surfaceElevated : AppColors.highRisk,
        ),
      );
    } else {
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(content: Text(err), backgroundColor: AppColors.highRisk),
      );
    }
  }

  @override
  Widget build(BuildContext context) {
    if (_loading && _approval == null) {
      return const Center(child: CircularProgressIndicator(color: AppColors.accent));
    }
    if (_error != null && _approval == null) {
      return Center(
        child: Padding(
          padding: const EdgeInsets.all(24),
          child: Text(_error!, style: const TextStyle(color: AppColors.highRisk)),
        ),
      );
    }

    final item = _approval;
    if (item == null) {
      return const Center(
        child: Text('Approval request unavailable', style: TextStyle(color: AppColors.textMuted)),
      );
    }

    final remaining = item.timeRemaining;
    final riskColor = item.score >= 60
        ? AppColors.highRisk
        : item.score >= 20
            ? AppColors.suspicious
            : AppColors.safe;

    return ListView(
      controller: widget.scrollController,
      padding: const EdgeInsets.fromLTRB(20, 12, 20, 28),
      children: [
        Center(
          child: Container(
            width: 44,
            height: 4,
            decoration: BoxDecoration(
              color: AppColors.border,
              borderRadius: BorderRadius.circular(2),
            ),
          ),
        ),
        const SizedBox(height: 16),

        // Title + Countdown badge
        Row(
          children: [
            Expanded(
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  const Text(
                    'INSTALL APPROVAL REQUEST',
                    style: TextStyle(
                      color: AppColors.suspicious,
                      fontWeight: FontWeight.w800,
                      fontSize: 11,
                      letterSpacing: 1.0,
                    ),
                  ),
                  const SizedBox(height: 4),
                  Text(
                    '${item.name}==${item.version}',
                    style: const TextStyle(
                      color: AppColors.textPrimary,
                      fontWeight: FontWeight.w800,
                      fontSize: 20,
                      fontFamily: 'monospace',
                    ),
                  ),
                  const SizedBox(height: 2),
                  Text(
                    'From: ${item.hostname ?? "linked laptop"}',
                    style: const TextStyle(color: AppColors.textMuted, fontSize: 12),
                  ),
                ],
              ),
            ),
            Container(
              padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 6),
              decoration: BoxDecoration(
                color: AppColors.suspicious.withOpacity(0.14),
                borderRadius: BorderRadius.circular(10),
                border: Border.all(color: AppColors.suspicious.withOpacity(0.4)),
              ),
              child: Text(
                remaining == Duration.zero ? 'EXPIRED' : _fmtRemaining(remaining),
                style: const TextStyle(
                  color: AppColors.suspicious,
                  fontWeight: FontWeight.w800,
                  fontFamily: 'monospace',
                  fontSize: 14,
                ),
              ),
            ),
          ],
        ),
        const SizedBox(height: 18),

        // Risk Gauge
        Center(
          child: SizedBox(
            width: 148,
            height: 148,
            child: CustomPaint(
              painter: _RiskGaugePainter(score: item.score, color: riskColor),
              child: Center(
                child: Column(
                  mainAxisSize: MainAxisSize.min,
                  children: [
                    Text(
                      item.score.toStringAsFixed(0),
                      style: TextStyle(
                        color: riskColor,
                        fontSize: 34,
                        fontWeight: FontWeight.w900,
                        fontFamily: 'monospace',
                      ),
                    ),
                    const Text(
                      'RISK / 100',
                      style: TextStyle(
                        color: AppColors.textMuted,
                        fontSize: 10,
                        letterSpacing: 0.8,
                      ),
                    ),
                  ],
                ),
              ),
            ),
          ),
        ),
        const SizedBox(height: 18),

        // Dependency Path & Exact SHA-256 Scope
        Container(
          padding: const EdgeInsets.all(14),
          decoration: BoxDecoration(
            color: AppColors.background,
            borderRadius: BorderRadius.circular(14),
            border: Border.all(color: AppColors.border),
          ),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              const Text(
                'Dependency path',
                style: TextStyle(
                  color: AppColors.textSecondary,
                  fontWeight: FontWeight.w700,
                  fontSize: 12,
                ),
              ),
              const SizedBox(height: 6),
              Text(
                item.dependencyPath.isNotEmpty
                    ? item.dependencyPath.join('  →  ')
                    : (item.parent != null && item.parent!.isNotEmpty
                        ? '${item.parent}  →  ${item.name}==${item.version}'
                        : '${item.name}==${item.version} (direct install)'),
                style: const TextStyle(
                  color: AppColors.accent,
                  fontFamily: 'monospace',
                  fontSize: 12,
                  fontWeight: FontWeight.w600,
                ),
              ),
              const SizedBox(height: 8),
              Text(
                'SHA-256: ${item.sha256.length > 20 ? "${item.sha256.substring(0, 20)}..." : item.sha256}',
                style: const TextStyle(
                  color: AppColors.textMuted,
                  fontFamily: 'monospace',
                  fontSize: 11,
                ),
              ),
            ],
          ),
        ),
        const SizedBox(height: 16),

        // Line-level Findings
        Text(
          'Line-level findings (${item.topFindings.length})',
          style: Theme.of(context).textTheme.titleMedium,
        ),
        const SizedBox(height: 8),
        if (item.topFindings.isEmpty && item.reasons.isEmpty)
          const Text(
            'Elevated heuristic / ML score triggered manual review.',
            style: TextStyle(color: AppColors.textMuted, fontSize: 12),
          )
        else ...[
          ...item.topFindings.map((f) {
            final loc = f.filePath != null
                ? '${f.filePath}${f.lineNumber != null ? ":${f.lineNumber}" : ""}'
                : f.category;
            return Container(
              margin: const EdgeInsets.only(bottom: 8),
              padding: const EdgeInsets.all(12),
              decoration: BoxDecoration(
                color: AppColors.background,
                borderRadius: BorderRadius.circular(12),
                border: Border.all(color: AppColors.border),
              ),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Row(
                    children: [
                      Container(
                        padding: const EdgeInsets.symmetric(horizontal: 6, vertical: 2),
                        decoration: BoxDecoration(
                          color: AppColors.suspicious.withOpacity(0.15),
                          borderRadius: BorderRadius.circular(4),
                        ),
                        child: Text(
                          f.severity.toUpperCase(),
                          style: const TextStyle(
                            color: AppColors.suspicious,
                            fontSize: 10,
                            fontWeight: FontWeight.w700,
                          ),
                        ),
                      ),
                      const SizedBox(width: 8),
                      Expanded(
                        child: Text(
                          loc,
                          style: const TextStyle(
                            color: AppColors.textPrimary,
                            fontFamily: 'monospace',
                            fontSize: 11,
                            fontWeight: FontWeight.w600,
                          ),
                        ),
                      ),
                    ],
                  ),
                  if (f.title != null && f.title!.isNotEmpty) ...[
                    const SizedBox(height: 4),
                    Text(
                      f.title!,
                      style: const TextStyle(color: AppColors.textSecondary, fontSize: 12),
                    ),
                  ],
                  if (f.codeSnippet != null && f.codeSnippet!.isNotEmpty) ...[
                    const SizedBox(height: 6),
                    Container(
                      width: double.infinity,
                      padding: const EdgeInsets.all(8),
                      decoration: BoxDecoration(
                        color: AppColors.surface,
                        borderRadius: BorderRadius.circular(6),
                      ),
                      child: Text(
                        f.codeSnippet!,
                        style: const TextStyle(
                          color: AppColors.textMuted,
                          fontFamily: 'monospace',
                          fontSize: 11,
                        ),
                      ),
                    ),
                  ],
                ],
              ),
            );
          }),
          ...item.reasons.take(3).map(
                (r) => Padding(
                  padding: const EdgeInsets.only(bottom: 4),
                  child: Text('• $r', style: const TextStyle(color: AppColors.textSecondary, fontSize: 12)),
                ),
              ),
        ],
        const SizedBox(height: 20),

        // Approve (Biometric Required) & Deny Buttons
        Row(
          children: [
            Expanded(
              child: OutlinedButton.icon(
                onPressed: _submitting ? null : () => _decide(false),
                icon: const Icon(Icons.block, size: 18),
                label: const Text('Deny', style: TextStyle(fontWeight: FontWeight.w700)),
                style: OutlinedButton.styleFrom(
                  foregroundColor: AppColors.highRisk,
                  side: const BorderSide(color: AppColors.highRisk),
                  padding: const EdgeInsets.symmetric(vertical: 14),
                ),
              ),
            ),
            const SizedBox(width: 12),
            Expanded(
              flex: 2,
              child: ElevatedButton.icon(
                onPressed: _submitting || item.isExpired ? null : () => _decide(true),
                icon: const Icon(Icons.fingerprint, size: 20),
                label: Text(
                  _submitting ? 'Verifying...' : 'Approve (Biometric)',
                  style: const TextStyle(fontWeight: FontWeight.w700),
                ),
                style: ElevatedButton.styleFrom(
                  backgroundColor: AppColors.safe,
                  foregroundColor: AppColors.background,
                  padding: const EdgeInsets.symmetric(vertical: 14),
                ),
              ),
            ),
          ],
        ),
      ],
    );
  }
}

class _RiskGaugePainter extends CustomPainter {
  _RiskGaugePainter({required this.score, required this.color});
  final double score;
  final Color color;

  @override
  void paint(Canvas canvas, Size size) {
    final center = Offset(size.width / 2, size.height / 2);
    final radius = (math.min(size.width, size.height) - 14) / 2;
    const startAngle = math.pi * 0.75;
    const sweepMax = math.pi * 1.5;

    final trackPaint = Paint()
      ..color = AppColors.border
      ..style = PaintingStyle.stroke
      ..strokeWidth = 12
      ..strokeCap = StrokeCap.round;

    final valuePaint = Paint()
      ..color = color
      ..style = PaintingStyle.stroke
      ..strokeWidth = 12
      ..strokeCap = StrokeCap.round;

    final rect = Rect.fromCircle(center: center, radius: radius);
    canvas.drawArc(rect, startAngle, sweepMax, false, trackPaint);
    final ratio = (score.clamp(0.0, 100.0)) / 100.0;
    canvas.drawArc(rect, startAngle, sweepMax * ratio, false, valuePaint);
  }

  @override
  bool shouldRepaint(covariant _RiskGaugePainter oldDelegate) =>
      oldDelegate.score != score || oldDelegate.color != color;
}
