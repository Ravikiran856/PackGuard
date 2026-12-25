import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../../../core/network/api_result.dart';
import '../data/devices_repository.dart';
import '../data/models/device_model.dart';

class DevicesNotifier extends AsyncNotifier<List<DeviceModel>> {
  @override
  Future<List<DeviceModel>> build() async {
    return _fetch();
  }

  Future<List<DeviceModel>> _fetch() async {
    final repo = ref.read(devicesRepositoryProvider);
    final result = await repo.getDevices();
    if (result is ApiSuccess<List<DeviceModel>>) {
      return result.data;
    } else if (result is ApiFailure<List<DeviceModel>>) {
      throw Exception(result.message);
    }
    return [];
  }

  Future<void> refresh() async {
    state = const AsyncLoading();
    state = await AsyncValue.guard(_fetch);
  }

  Future<String?> confirmLink(String userCode) async {
    final repo = ref.read(devicesRepositoryProvider);
    final result = await repo.confirmLink(userCode);
    if (result is ApiSuccess<Map<String, dynamic>>) {
      await refresh();
      return null; // success
    } else if (result is ApiFailure<Map<String, dynamic>>) {
      return result.message;
    }
    return 'Failed to link device';
  }

  Future<String?> revokeDevice(String agentId) async {
    final repo = ref.read(devicesRepositoryProvider);
    final result = await repo.revokeDevice(agentId);
    if (result is ApiSuccess<void>) {
      await refresh();
      return null;
    } else if (result is ApiFailure<void>) {
      return result.message;
    }
    return 'Failed to revoke device';
  }
}

final devicesProvider = AsyncNotifierProvider<DevicesNotifier, List<DeviceModel>>(
  DevicesNotifier.new,
);
