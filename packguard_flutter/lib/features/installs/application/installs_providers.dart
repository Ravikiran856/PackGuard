import 'dart:async';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../../../core/network/api_result.dart';
import '../data/installs_repository.dart';
import '../data/models/install_model.dart';

/// Auto-refreshing installs feed provider that polls every 6 seconds while active.
final installsFeedProvider = AutoDisposeAsyncNotifierProvider<InstallsFeedNotifier, List<InstallAuditSummary>>(
  InstallsFeedNotifier.new,
);

class InstallsFeedNotifier extends AutoDisposeAsyncNotifier<List<InstallAuditSummary>> {
  Timer? _timer;

  @override
  Future<List<InstallAuditSummary>> build() async {
    ref.onDispose(() {
      _timer?.cancel();
    });

    _timer = Timer.periodic(const Duration(seconds: 6), (_) {
      _silentRefresh();
    });

    return _fetch();
  }

  Future<List<InstallAuditSummary>> _fetch() async {
    final repo = ref.read(installsRepositoryProvider);
    final result = await repo.getInstalls(limit: 15, offset: 0);
    if (result is ApiSuccess<List<InstallAuditSummary>>) {
      return result.data;
    } else if (result is ApiFailure<List<InstallAuditSummary>>) {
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
      final repo = ref.read(installsRepositoryProvider);
      final result = await repo.getInstalls(limit: 15, offset: 0);
      if (result is ApiSuccess<List<InstallAuditSummary>>) {
        state = AsyncData(result.data);
      }
    } catch (_) {}
  }
}

final installDetailProvider = FutureProvider.family<InstallDetailModel, String>((ref, id) async {
  final repo = ref.read(installsRepositoryProvider);
  final result = await repo.getInstallDetail(id);
  if (result is ApiSuccess<InstallDetailModel>) {
    return result.data;
  } else if (result is ApiFailure<InstallDetailModel>) {
    throw Exception(result.message);
  }
  throw Exception('Failed to load install details');
});
