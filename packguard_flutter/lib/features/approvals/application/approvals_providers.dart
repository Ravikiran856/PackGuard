import 'dart:async';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../../../core/network/api_result.dart';
import '../../installs/application/installs_providers.dart';
import '../../sessions/application/sessions_providers.dart';
import '../data/approvals_repository.dart';
import '../data/models/approval_model.dart';

class PendingApprovalsNotifier extends AsyncNotifier<List<PendingApprovalModel>> {
  Timer? _timer;

  @override
  Future<List<PendingApprovalModel>> build() async {
    ref.onDispose(() {
      _timer?.cancel();
    });
    _timer = Timer.periodic(const Duration(seconds: 5), (_) => _silentRefresh());
    return _fetch();
  }

  Future<List<PendingApprovalModel>> _fetch() async {
    final repo = ref.read(approvalsRepositoryProvider);
    final result = await repo.getPendingApprovals();
    if (result is ApiSuccess<List<PendingApprovalModel>>) {
      return result.data.where((a) => !a.isExpired).toList();
    } else if (result is ApiFailure<List<PendingApprovalModel>>) {
      throw Exception(result.message);
    }
    return [];
  }

  Future<void> refresh() async {
    state = const AsyncLoading();
    state = await AsyncValue.guard(_fetch);
  }

  Future<void> _silentRefresh() async {
    try {
      final list = await _fetch();
      state = AsyncData(list);
    } catch (_) {}
  }

  /// Approves (after mandatory phone biometric/PIN check) or denies a pending install.
  Future<String?> submitDecision({
    required String approvalId,
    required bool approve,
  }) async {
    if (approve) {
      final auth = ref.read(deviceAuthServiceProvider);
      final ok = await auth.authenticateForSession();
      if (!ok) {
        return 'Biometric or PIN verification is required before approving an install.';
      }
    }

    final repo = ref.read(approvalsRepositoryProvider);
    final res = await repo.decideApproval(
      approvalId: approvalId,
      decision: approve ? 'approve' : 'deny',
    );
    if (res is ApiSuccess<String>) {
      await refresh();
      ref.invalidate(installsFeedProvider);
      return null;
    } else if (res is ApiFailure<String>) {
      await refresh();
      return res.message;
    }
    return 'Decision submission failed';
  }
}

final pendingApprovalsProvider =
    AsyncNotifierProvider<PendingApprovalsNotifier, List<PendingApprovalModel>>(
  PendingApprovalsNotifier.new,
);
