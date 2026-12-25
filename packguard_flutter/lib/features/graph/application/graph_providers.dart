import 'package:dio/dio.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../../../core/network/api_result.dart';
import '../../scan/data/models/scan_models.dart';
import '../../scan/data/scan_repository.dart';

/// Fetches the recursive dependency tree for a given package name.
/// Auto-disposes and cancels in-flight HTTP requests when leaving the screen.
final dependencyGraphProvider =
    FutureProvider.autoDispose.family<DependencyGraphData, String>((ref, packageName) async {
  final cancelToken = CancelToken();
  ref.onDispose(() => cancelToken.cancel('Graph screen disposed'));

  final repo = ref.watch(scanRepositoryProvider);
  final res = await repo.getDependencyGraph(packageName, cancelToken: cancelToken);

  if (res is ApiSuccess<DependencyGraphData>) {
    // Cache successful graph briefly in memory to avoid duplicate API requests on quick re-entry
    final link = ref.keepAlive();
    Future.delayed(const Duration(minutes: 3), link.close);
    return res.data;
  } else if (res is ApiFailure<DependencyGraphData>) {
    throw Exception(res.message);
  }
  throw Exception('Unknown error building dependency graph');
});
