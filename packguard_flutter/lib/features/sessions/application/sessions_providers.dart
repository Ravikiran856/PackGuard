import 'dart:async';
import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:local_auth/local_auth.dart';

import '../../../core/network/api_result.dart';
import '../data/models/session_model.dart';
import '../data/sessions_repository.dart';

class DeviceAuthService {
  DeviceAuthService() : _auth = LocalAuthentication();
  final LocalAuthentication _auth;

  /// Prompts the user for phone biometric or device PIN/passcode.
  Future<bool> authenticateForSession() async {
    try {
      final supported = await _auth.isDeviceSupported();
      final canBiometric = await _auth.canCheckBiometrics;
      if (!supported && !canBiometric) {
        return false;
      }
      return await _auth.authenticate(
        localizedReason: 'Authenticate with biometric or PIN to authorize laptop pip installs',
        options: const AuthenticationOptions(
          biometricOnly: false,
          stickyAuth: true,
        ),
      );
    } on PlatformException {
      return false;
    } catch (_) {
      return false;
    }
  }
}

final deviceAuthServiceProvider = Provider<DeviceAuthService>((ref) {
  return DeviceAuthService();
});

class SessionsNotifier extends AsyncNotifier<List<LaptopSessionModel>> {
  Timer? _pollTimer;

  @override
  Future<List<LaptopSessionModel>> build() async {
    ref.onDispose(() {
      _pollTimer?.cancel();
    });
    _pollTimer = Timer.periodic(const Duration(seconds: 10), (_) => _silentRefresh());
    return _fetch();
  }

  Future<List<LaptopSessionModel>> _fetch() async {
    final repo = ref.read(sessionsRepositoryProvider);
    final result = await repo.getActiveSessions();
    if (result is ApiSuccess<List<LaptopSessionModel>>) {
      return result.data.where((s) => s.isActive).toList();
    } else if (result is ApiFailure<List<LaptopSessionModel>>) {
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
      final items = await _fetch();
      state = AsyncData(items);
    } catch (_) {}
  }

  Future<String?> startSessionWithAuth({
    required String agentId,
    required String duration,
  }) async {
    final auth = ref.read(deviceAuthServiceProvider);
    final verified = await auth.authenticateForSession();
    if (!verified) {
      return 'Biometric or PIN verification is required to start a session.';
    }

    final repo = ref.read(sessionsRepositoryProvider);
    final result = await repo.startSession(agentId: agentId, duration: duration);
    if (result is ApiSuccess<LaptopSessionModel>) {
      await refresh();
      return null;
    } else if (result is ApiFailure<LaptopSessionModel>) {
      return result.message;
    }
    return 'Failed to start session';
  }

  Future<String?> endSession(String sessionId, {bool killSwitch = false}) async {
    final repo = ref.read(sessionsRepositoryProvider);
    final result = await repo.endSession(sessionId: sessionId, killSwitch: killSwitch);
    if (result is ApiSuccess<void>) {
      await refresh();
      return null;
    } else if (result is ApiFailure<void>) {
      return result.message;
    }
    return 'Failed to end session';
  }
}

final activeSessionsProvider =
    AsyncNotifierProvider<SessionsNotifier, List<LaptopSessionModel>>(
  SessionsNotifier.new,
);
