import QtQuick 2.15
import QtQuick.Controls 2.15
import QtQuick.Layouts 1.15

Rectangle {
    id: root
    color: "#11161D"

    property int currentIndex: 0
    signal currentIndexChanged(int index)

    ColumnLayout {
        anchors.fill: parent
        anchors.topMargin: 16
        spacing: 8

        Repeater {
            model: [
                { icon: "🏠", tooltip: "Home" },
                { icon: "⚠", tooltip: "Threats" },
                { icon: "📊", tooltip: "System" },
                { icon: "🛡", tooltip: "Shield" },
                { icon: "⚙", tooltip: "Settings" },
            ]

            Rectangle {
                Layout.alignment: Qt.AlignHCenter
                width: 48; height: 48; radius: 12
                color: root.currentIndex === index ? "#1A1F2B" : "transparent"

                Text {
                    anchors.centerIn: parent
                    text: modelData.icon
                    font.pixelSize: 20
                }

                MouseArea {
                    anchors.fill: parent
                    onClicked: {
                        root.currentIndex = index;
                        root.currentIndexChanged(index);
                    }
                }
            }
        }
    }
}
