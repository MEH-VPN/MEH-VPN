import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:meh_vpn/main.dart';

void main() {
  testWidgets('one-button UI: only power button and connect label', (
    tester,
  ) async {
    await tester.pumpWidget(const MehApp());
    expect(find.text('مه'), findsNothing);
    expect(find.byIcon(Icons.power_settings_new_rounded), findsOneWidget);
    expect(find.text('وصل شو'), findsOneWidget);
    // No server list, no settings in v1.
    expect(find.byIcon(Icons.settings), findsNothing);
    expect(find.byType(ListView), findsNothing);
  });
}
