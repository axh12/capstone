#include <Wire.h>
#include <LiquidCrystal_I2C.h>
#include <ctype.h>
#include <string.h>

// Diagnostic v2 of the physical pump controller.
// Prints the ultrasonic echo pulse duration once per second so a reading of
// -1 cm can be diagnosed from the Serial Monitor (9600 baud).
LiquidCrystal_I2C lcd(0x27, 16, 2);

const uint8_t TRIG = 5;
const uint8_t ECHO = 6;
const uint8_t RELAY = 7;       // Active LOW relay module
const uint8_t FLOW_SENSOR = 2;
const int EMPTY_DISTANCE = 8;
const int FULL_DISTANCE = 2;
const unsigned long DISTANCE_INTERVAL_MS = 65; // HC-SR04 guidance: >60 ms between pings

volatile unsigned long pulseCount = 0;
unsigned long lastUpdate = 0;
unsigned long lastDistanceReadAt = 0;
unsigned long lastValidDistanceAt = 0;
unsigned long lastEchoDuration = 0;
int lastValidDistance = -1;
int distance = -1;
float flowRate = 0.0;
bool remoteControl = false;
bool pumpCommandedOn = false;
char serialLine[32];
uint8_t serialLineLength = 0;
bool serialLineOverflow = false;

void flowCounter() { pulseCount++; }

int getDistance() {
  digitalWrite(TRIG, LOW);
  delayMicroseconds(3);
  digitalWrite(TRIG, HIGH);
  delayMicroseconds(10);
  digitalWrite(TRIG, LOW);

  lastEchoDuration = pulseIn(ECHO, HIGH, 30000UL);
  if (lastEchoDuration == 0) return -1;
  return (int)(lastEchoDuration * 0.0343 / 2.0);
}

void setPump(bool on) {
  pumpCommandedOn = on;
  digitalWrite(RELAY, on ? LOW : HIGH); // Active-low relay module
}

void printStatus() {
  // These first two serial lines mirror the two LCD rows.
  Serial.print("Distance: ");
  if (distance >= 0) {
    Serial.print(distance);
    Serial.println(" cm");
  } else if (lastValidDistance >= 0 && millis() - lastValidDistanceAt <= 3000UL) {
    Serial.print(lastValidDistance);
    Serial.println(" cm*");
  } else {
    Serial.println("NO ECHO");
  }
  Serial.print("Flow:"); Serial.print(flowRate, 1); Serial.println("L/m");

  // Diagnostic lines follow the LCD-matching display lines.
  Serial.print("Distance valid: ");
  Serial.println(distance >= 0 ? "YES" : "NO");
  Serial.print("Echo duration: ");
  Serial.print(lastEchoDuration);
  Serial.println(" us");
  Serial.print("Control mode: ");
  Serial.println(remoteControl ? "REMOTE" : "AUTO");
  Serial.print("Pump command: ");
  Serial.println(pumpCommandedOn ? "ON" : "OFF");
  Serial.println("Pump feedback: NOT AVAILABLE");
}

void handleCommand(char *command) {
  // Normalize whitespace and case without blocking while waiting for newline.
  while (*command == ' ' || *command == '\t') command++;
  size_t length = strlen(command);
  while (length > 0 && (command[length - 1] == ' ' || command[length - 1] == '\t')) {
    command[--length] = '\0';
  }
  for (size_t i = 0; i < length; i++) {
    command[i] = (char)toupper((unsigned char)command[i]);
  }
  if (length == 0) return;

  if (strcmp(command, "STATUS") == 0) {
    printStatus();
  } else if (strcmp(command, "REMOTE ENABLE") == 0) {
    remoteControl = true;
    Serial.println("ACK: REMOTE ENABLED");
  } else if (strcmp(command, "REMOTE DISABLE") == 0) {
    remoteControl = false;
    setPump(false);
    Serial.println("ACK: REMOTE DISABLED; AUTO MODE");
  } else if (strcmp(command, "PUMP ON") == 0) {
    if (!remoteControl) {
      Serial.println("ERROR: REMOTE CONTROL DISABLED");
    } else if (distance < 0 || distance <= FULL_DISTANCE) {
      setPump(false);
      Serial.println(distance < 0 ? "ERROR: NO LEVEL SENSOR; PUMP OFF"
                                  : "ERROR: TANK FULL; PUMP OFF");
    } else {
      setPump(true);
      Serial.println("ACK: PUMP ON");
    }
  } else if (strcmp(command, "PUMP OFF") == 0) {
    // An explicit OFF request switches to remote mode so auto logic cannot
    // immediately turn the pump back on during the next loop.
    remoteControl = true;
    setPump(false);
    Serial.println("ACK: REMOTE ENABLED; PUMP OFF");
  } else {
    Serial.println("ERROR: UNKNOWN COMMAND");
  }
}

void handleSerial() {
  while (Serial.available() > 0) {
    char incoming = (char)Serial.read();
    if (incoming == '\r') continue;
    if (incoming == '\n') {
      if (!serialLineOverflow) {
        serialLine[serialLineLength] = '\0';
        handleCommand(serialLine);
      } else {
        Serial.println("ERROR: COMMAND TOO LONG");
      }
      serialLineLength = 0;
      serialLineOverflow = false;
    } else if (!serialLineOverflow) {
      if (serialLineLength < sizeof(serialLine) - 1) {
        serialLine[serialLineLength++] = incoming;
      } else {
        serialLineOverflow = true;
      }
    }
  }
}

void setup() {
  Serial.begin(9600);
  pinMode(TRIG, OUTPUT);
  pinMode(ECHO, INPUT);
  pinMode(RELAY, OUTPUT);
  setPump(false);
  pinMode(FLOW_SENSOR, INPUT_PULLUP);
  attachInterrupt(digitalPinToInterrupt(FLOW_SENSOR), flowCounter, FALLING);
  lcd.init();
  lcd.backlight();
  lcd.setCursor(0, 0); lcd.print("Water System v2");
  lcd.setCursor(0, 1); lcd.print("Starting...");
}

void loop() {
  unsigned long now = millis();
  if (now - lastDistanceReadAt >= DISTANCE_INTERVAL_MS) {
    lastDistanceReadAt = now;
    distance = getDistance();

    if (distance >= 0) {
      lastValidDistance = distance;
      lastValidDistanceAt = now;
    }

    if (!remoteControl) {
      if (distance < 0) setPump(false);            // fail safe
      else if (distance >= EMPTY_DISTANCE) setPump(true);
      else if (distance <= FULL_DISTANCE) setPump(false);
    } else if (distance < 0 || distance <= FULL_DISTANCE) {
      setPump(false);                             // fail safe/full-tank stop
    }
  }

  handleSerial();

  now = millis();
  if (now - lastUpdate >= 1000) {
    noInterrupts();
    unsigned long pulses = pulseCount;
    pulseCount = 0;
    interrupts();
    flowRate = pulses / 7.5;
    printStatus();

    lcd.clear();
    lcd.setCursor(0, 0); lcd.print("Distance:");
    if (distance >= 0) { lcd.print(distance); lcd.print(" cm"); }
    else if (lastValidDistance >= 0 && now - lastValidDistanceAt <= 3000UL) {
      lcd.print(lastValidDistance); lcd.print(" cm*");
    } else lcd.print("NO ECHO");
    lcd.setCursor(0, 1); lcd.print("Flow:"); lcd.print(flowRate, 1); lcd.print("L/m");
    lastUpdate = millis();
  }
}
