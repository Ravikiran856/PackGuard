import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../../../core/network/api_result.dart';
import '../data/models/policy_model.dart';
import '../data/policy_repository.dart';

class PolicyNotifier extends AsyncNotifier<PolicyModel> {
  @override
  Future<PolicyModel> build() async {
    final res = await ref.read(policyRepositoryProvider).getPolicy();
    if (res is ApiSuccess<PolicyModel>) return res.data;
    if (res is ApiFailure<PolicyModel>) throw Exception(res.message);
    return const PolicyModel(
      threshold: 20.0,
      mode: 'strict',
      failMode: 'closed',
      allowlist: [],
      denylist: [],
      maxSession: '8h',
    );
  }

  Future<String?> savePolicy(PolicyModel updated) async {
    final res = await ref.read(policyRepositoryProvider).updatePolicy(updated);
    if (res is ApiSuccess<PolicyModel>) {
      state = AsyncData(res.data);
      return null;
    }
    if (res is ApiFailure<PolicyModel>) return res.message;
    return 'Failed to save policy';
  }
}

final policyProvider = AsyncNotifierProvider<PolicyNotifier, PolicyModel>(
  PolicyNotifier.new,
);
