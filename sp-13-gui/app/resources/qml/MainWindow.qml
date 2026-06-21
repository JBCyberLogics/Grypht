import QtQuick 2.15
import QtQuick.Controls 2.15
import QtQuick.Layouts 1.15

ApplicationWindow {
    id: window
    title: "Grypht Cognitive Security — " + systemController.protectionStatus
    width: 1280
    height: 800
    visible: true
    color: systemController.isConnected ? "#0A0E17" : "#1A1A1A"

    RowLayout {
        anchors.fill: parent
        spacing: 0

        NavigationRail {
            id: nav
            Layout.preferredWidth: 72
            Layout.fillHeight: true
            onCurrentIndexChanged: stack.currentIndex = currentIndex
        }

        StackLayout {
            id: stack
            Layout.fillWidth: true
            Layout.fillHeight: true
            currentIndex: nav.currentIndex

            HomeView {}
            ThreatsView {}
            SystemView {}
            ShieldView {}
            SettingsView {}
        }
    }

    footer: Rectangle {
        height: 28
        color: "#080A10"
        RowLayout {
            anchors.fill: parent
            anchors.leftMargin: 12
            anchors.rightMargin: 12
            Text {
                text: systemController.isConnected ? "● Connected" : "○ Disconnected"
                color: systemController.isConnected ? "#00E676" : "#FF5252"
                font.pixelSize: 11
            }
            Item { Layout.fillWidth: true }
            Text {
                text: "Grypht v0.1.0"
                color: "#5A6377"
                font.pixelSize: 11
            }
        }
    }
}
