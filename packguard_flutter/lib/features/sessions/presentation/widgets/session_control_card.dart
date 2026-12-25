import 'dart:async';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:go_router/go_router.dart';

import '../../../../core/theme/app_colors.dart';
import '../../../devices/application/devices_providers.dart';
import '../../../devices/data/models/device_model.dart';
import '../../application/sessions_providers.dart';
import '../../data/models/session_model.dart';

class SessionControlCard extends ConsumerStatefulWidget {
  const SessionControlCard({super.key});

  @override
  ConsumerState<SessionControlCard> createState() => _SessionControlCardState();
}

class _SessionControlCardState extends ConsumerState<SessionControlCard> {
  String _selectedDuration = '1h';
  String? _selectedAgentId;
  bool _busy = false;
  Timer? _tickTimer;

  static const _durations = ['30m', '1h', '4h', '8h'];

  @override
  void initState() {
    super.initState();
    _tickTimer = Timer.periodic(const Duration(seconds: 1), (_) {
      if (mounted) setState(() {});
    });
  }

  @override
  void dispose() {
    _tickTimer?.cancel();
    super.dispose();
  }

  String _formatCountdown(Duration d) {
    final hours = d.inHours.toString().padLeft(2, '0');
    final mins = (d.inMinutes % 60).toString().padLeft(2, '0');
    final secs = (d.inSeconds % 60).toString().padLeft(2, '0');
    return '$hours:$mins:$secs';
  }

  Future<void> _startSession(DeviceModel device) async {
    if (_busy) return;
    setState(() => _busy = true);
    HapticFeedback.mediumImpact();

    final err = await ref.read(activeSessionsProvider.notifier).startSessionWithAuth(
          agentId: device.id,
          duration: _selectedDuration,
        );

    if (mounted) {
      setState(() => _busy = false);
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(
          content: Text(
            err ?? 'Session unlocked for ${device.hostname} ($_selectedDuration)',
          ),
          backgroundColor: err == null ? AppColors.surfaceElevated : AppColors.highRisk,
        ),
      );
    }
  }

  Future<void> _endSession(LaptopSessionModel session, {required bool killSwitch}) async {
    if (_busy) return;
    setState(() => _busy = true);
    HapticFeedback.heavyImpact();

    final err = await ref
        .read(activeSessionsProvider.notifier)
        .endSession(session.sessionId, killSwitch: killSwitch);

    if (mounted) {
      setState(() => _busy = false);
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(
          content: Text(
            err ??
                (killSwitch
                    ? 'Kill switch activated: all installs immediately locked'
                    : 'Session ended'),
          ),
          backgroundColor: err == null
              ? (killSwitch ? AppColors.highRisk : AppColors.surfaceElevated)
              : AppColors.highRisk,
        ),
      );
    }
  }

  @override
  Widget build(BuildContext context) {
    final devicesAsync = ref.watch(devicesProvider);
    final sessionsAsync = ref.watch(activeSessionsProvider);

    final activeDevices = (devicesAsync.valueOrNull ?? [])
        .where((d) => !d.revoked)
        .toList();

    DeviceModel? targetDevice;
    if (activeDevices.isNotEmpty) {
      targetDevice = activeDevices.firstWhere(
        (d) => d.id == _selectedAgentId,
        orElse: () => activeDevices.first,
      );
    }

    final sessions = sessionsAsync.valueOrNull ?? [];
    LaptopSessionModel? currentSession;
    if (targetDevice != null) {
      for (final s in sessions) {
        if (s.agentId == targetDevice.id && s.isActive) {
          currentSession = s;
          break;
        }
      }
    }
    currentSession ??= sessions.where((s) => s.isActive).firstOrNull;

    final isActive = currentSession != null && currentSession.isActive;
    final remaining = isActive ? currentSession.timeRemaining : Duration.zero;
    final borderColor = isActive
        ? AppColors.safe.withOpacity(0.55)
        : AppColors.border;

    return Container(
      padding: const EdgeInsets.all(16),
      decoration: BoxDecoration(
        color: AppColors.surface,
        borderRadius: BorderRadius.circular(18),
        border: Border.all(color: borderColor, width: isActive ? 1.5 : 1),
        boxShadow: isActive
            ? [
                BoxShadow(
                  color: AppColors.safe.withOpacity(0.08),
                  blurRadius: 18,
                  offset: const Offset(0, 4),
                ),
              ]
            : null,
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          // Header + Large Session Toggle
          Row(
            children: [
              Container(
                padding: const EdgeInsets.all(10),
                decoration: BoxDecoration(
                  color: (isActive ? AppColors.safe : AppColors.textMuted).withOpacity(0.14),
                  borderRadius: BorderRadius.circular(12),
                ),
                child: Icon(
                  isActive ? Icons.lock_open_rounded : Icons.lock_outline_rounded,
                  color: isActive ? AppColors.safe : AppColors.textSecondary,
                  size: 24,
                ),
              ),
              const SizedBox(width: 12),
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text(
                      isActive ? 'Install Session Active' : 'Laptop Installs Locked',
                      style: TextStyle(
                        color: isActive ? AppColors.safe : AppColors.textPrimary,
                        fontWeight: FontWeight.w700,
                        fontSize: 16,
                      ),
                    ),
                    const SizedBox(height: 2),
                    Text(
                      isActive
                          ? 'Pip installs authorized until timer expires'
                          : 'Unlock with biometric / PIN to allow pip installs',
                      style: const TextStyle(color: AppColors.textMuted, fontSize: 11),
                    ),
                  ],
                ),
              ),
              Transform.scale(
                scale: 1.15,
                child: Switch(
                  value: isActive,
                  activeColor: AppColors.background,
                  activeTrackColor: AppColors.safe,
                  inactiveThumbColor: AppColors.textSecondary,
                  inactiveTrackColor: AppColors.background,
                  onChanged: _busy || targetDevice == null
                      ? null
                      : (enable) {
                          if (enable) {
                            _startSession(targetDevice!);
                          } else if (currentSession != null) {
                            _endSession(currentSession, killSwitch: false);
                          }
                        },
                ),
              ),
            ],
          ),
          const SizedBox(height: 14),

          // Connected Laptop Section
          if (targetDevice == null)
            InkWell(
              borderRadius: BorderRadius.circular(12),
              onTap: () => context.push('/devices'),
              child: Container(
                padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 10),
                decoration: BoxDecoration(
                  color: AppColors.background,
                  borderRadius: BorderRadius.circular(12),
                  border: Border.all(color: AppColors.border),
                ),
                child: const Row(
                  children: [
                    Icon(Icons.laptop_mac, size: 18, color: AppColors.accent),
                    SizedBox(width: 10),
                    Expanded(
                      child: Text(
                        'No linked laptop found. Tap to link with 6-digit code.',
                        style: TextStyle(color: AppColors.textSecondary, fontSize: 12),
                      ),
                    ),
                    Icon(Icons.chevron_right, color: AppColors.textMuted, size: 18),
                  ],
                ),
              ),
            )
          else
            Container(
              padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 8),
              decoration: BoxDecoration(
                color: AppColors.background,
                borderRadius: BorderRadius.circular(12),
                border: Border.all(color: AppColors.border),
              ),
              child: Row(
                children: [
                  Icon(Icons.laptop, size: 18, color: isActive ? AppColors.safe : AppColors.accent),
                  const SizedBox(width: 10),
                  Expanded(
                    child: activeDevices.length > 1
                        ? DropdownButtonHideUnderline(
                            child: DropdownButton<String>(
                              isDense: true,
                              value: targetDevice.id,
                              dropdownColor: AppColors.surfaceElevated,
                              style: const TextStyle(
                                color: AppColors.textPrimary,
                                fontSize: 13,
                                fontWeight: FontWeight.w600,
                              ),
                              items: activeDevices.map((d) {
                                return DropdownMenuItem(
                                  value: d.id,
                                  child: Text('${d.hostname} (${d.os})'),
                                );
                              }).toList(),
                              onChanged: (val) => setState(() => _selectedAgentId = val),
                            ),
                          )
                        : Text(
                            'Connected: ${targetDevice.hostname} · ${targetDevice.os}',
                            style: const TextStyle(
                              color: AppColors.textPrimary,
                              fontSize: 12,
                              fontWeight: FontWeight.w600,
                            ),
                          ),
                  ),
                  TextButton(
                    style: TextButton.styleFrom(
                      padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 4),
                      minimumSize: Size.zero,
                      tapTargetSize: MaterialTapTargetSize.shrinkWrap,
                    ),
                    onPressed: () => context.push('/devices'),
                    child: const Text('Devices', style: TextStyle(fontSize: 11)),
                  ),
                ],
              ),
            ),

          const SizedBox(height: 12),

          if (!isActive) ...[
            // Duration picker
            Row(
              children: [
                const Text(
                  'Duration:',
                  style: TextStyle(color: AppColors.textSecondary, fontSize: 12, fontWeight: FontWeight.w600),
                ),
                const SizedBox(width: 10),
                Expanded(
                  child: Wrap(
                    spacing: 8,
                    children: _durations.map((dur) {
                      final selected = _selectedDuration == dur;
                      return ChoiceChip(
                        label: Text(dur),
                        selected: selected,
                        selectedColor: AppColors.accent.withOpacity(0.2),
                        backgroundColor: AppColors.background,
                        side: BorderSide(
                          color: selected ? AppColors.accent : AppColors.border,
                        ),
                        labelStyle: TextStyle(
                          color: selected ? AppColors.accent : AppColors.textSecondary,
                          fontWeight: FontWeight.w700,
                          fontSize: 12,
                        ),
                        onSelected: (_) => setState(() => _selectedDuration = dur),
                      );
                    }).toList(),
                  ),
                ),
              ],
            ),
          ] else ...[
            // Live Countdown + End Session + Red Kill Switch
            Container(
              padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 10),
              decoration: BoxDecoration(
                color: AppColors.safe.withOpacity(0.08),
                borderRadius: BorderRadius.circular(12),
                border: Border.all(color: AppColors.safe.withOpacity(0.25)),
              ),
              child: Row(
                mainAxisAlignment: MainAxisAlignment.spaceBetween,
                children: [
                  const Text(
                    'Time remaining',
                    style: TextStyle(color: AppColors.textSecondary, fontSize: 12),
                  ),
                  Text(
                    _formatCountdown(remaining),
                    style: const TextStyle(
                      color: AppColors.safe,
                      fontWeight: FontWeight.w800,
                      fontSize: 18,
                      fontFamily: 'monospace',
                      letterSpacing: 1.0,
                    ),
                  ),
                ],
              ),
            ),
            const SizedBox(height: 12),
            Row(
              children: [
                Expanded(
                  child: OutlinedButton.icon(
                    onPressed: _busy ? null : () => _endSession(currentSession!, killSwitch: false),
                    icon: const Icon(Icons.stop_circle_outlined, size: 18),
                    label: const Text('End session'),
                    style: OutlinedButton.styleFrom(
                      foregroundColor: AppColors.textPrimary,
                      side: const BorderSide(color: AppColors.border),
                      padding: const EdgeInsets.symmetric(vertical: 11),
                    ),
                  ),
                ),
                const SizedBox(width: 10),
                Expanded(
                  child: ElevatedButton.icon(
                    onPressed: _busy ? null : () => _endSession(currentSession!, killSwitch: true),
                    icon: const Icon(Icons.power_settings_new, size: 18),
                    label: const Text('Kill switch', style: TextStyle(fontWeight: FontWeight.w700)),
                    style: ElevatedButton.styleFrom(
                      backgroundColor: AppColors.highRisk,
                      foregroundColor: Colors.white,
                      padding: const EdgeInsets.symmetric(vertical: 11),
                    ),
                  ),
                ),
              ],
            ),
          ],
        ],
      ),
    );
  }
}
