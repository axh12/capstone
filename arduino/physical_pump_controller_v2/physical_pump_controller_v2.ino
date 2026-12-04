#include <Wire.h>
#include <LiquidCrystal_I2C.h>
#include <ctype.h>
#include <string.h>

// Diagnostic v2 of the physical pump controller (9600 baud).
//
// Every second it prints the two LCD rows (distance, flow) and diagnostics (echo duration, control mode, pump command).
//
// Ultrasonic handling:
//   * echoes outside MIN/MAX_VALID_DISTANCE_CM are rejected (dead zone and
//     stray long reflections such as 105 cm);
//   * the reported distance is the median of the last five pings, so one bad
//     ping cannot move the level;
//   * the pump only changes state after REQUIRED_CONTROL_SAMPLES consecutive
//     filtered readings agree, and automatic switching is rate limited, so
//     noisy readings cannot chatter the relay;
//   * the fail-safe stop triggers after ~1 s of sustained sensor loss rather
//     than on a single missed ping.
//
// Set MAX_VALID_DISTANCE_CM to the measured sensor-to-tank-bottom distance
// plus a small margin, and EMPTY/FULL_DISTANCE to the tank's real thresholds.
LiquidCrystal_I2C lcd(0x27, 16, 2);

const uint8_t TRIG = 5;
const uint8_t ECHO = 6;
const uint8_t RELAY = 7;       // Active LOW relay module
const uint8_t FLOW_SENSOR = 2;

const int EMPTY_DISTANCE = 8;           // cm from sensor: at/above -> tank empty
const int FULL_DISTANCE = 2;            // cm from sensor: at/below -> tank full
const int MIN_VALID_DISTANCE_CM = 2;    // HC-SR04 blind zone
const int MAX_VALID_DISTANCE_CM = 30;   // observed ~22 cm to tank bottom
const unsigned long DISTANCE_INTERVAL_MS = 65;  // HC-SR04: >60 ms between pings
// Echo timeout sized to MAX_VALID_DISTANCE_CM (round trip at 343 m/s) plus
// margin, so a missing echo blocks the loop for ~4 ms instead of 30 ms.
const unsigned long ECHO_TIMEOUT_US =
    (unsigned long)(MAX_VALID_DISTANCE_CM * 2 / 0.0343) + 2000UL;

const uint8_t DISTANCE_WINDOW_SIZE = 5;
const uint8_t MIN_VALID_SAMPLES = 3;            // of the window, for a median
const uint8_t REQUIRED_CONTROL_SAMPLES = 3;     // consecutive agreeing readings
const uint8_t INVALID_SAMPLES_BEFORE_STOP = 15; // ~1 s at 65 ms per ping
const unsigned long MIN_PUMP_SWITCH_MS = 2000;  // auto-mode anti-chatter
const unsigned long CACHED_DISPLAY_MS = 3000;   // show last valid value with '*'
const float FLOW_PULSES_PER_L_MIN = 7.5;        // YF-S201: f(Hz) = 7.5 * Q

volatile unsigned long pulseCount = 0;
unsigned long lastUpdate = 0;
unsigned long lastDistanceReadAt = 0;
unsigned long lastValidDistanceAt = 0;
unsigned long lastEchoDuration = 0;
unsigned long lastPumpSwitchAt = 0;
int lastValidDistance = -1;
int distance = -1;                 // filtered distance; -1 when unavailable
int distanceWindow[DISTANCE_WINDOW_SIZE] = {-1, -1, -1, -1, -1};
uint8_t distanceWindowIndex = 0;
uint8_t consecutiveInvalidSamples = 0;
uint8_t emptyLevelSamples = 0;
uint8_t fullLevelSamples = 0;
float flowRate = 0.0;
bool remoteControl = false;
bool pumpCommandedOn = false;
char serialLine[32];
uint8_t serialLineLength = 0;
bool serialLineOverflow = false;

void flowCounter() { pulseCount++; }

// One ping. Returns -1 for no echo or an out-of-range echo.
int getDistance() {
  digitalWrite(TRIG, LOW);
  delayMicroseconds(3);
  digitalWrite(TRIG, HIGH);
  delayMicroseconds(10);
  digitalWrite(TRIG, LOW);

  lastEchoDuration = pulseIn(ECHO, HIGH, ECHO_TIMEOUT_US);
  if (lastEchoDuration == 0) return -1;
  int measured = (int)(lastEchoDuration * 0.0343 / 2.0);
  if (measured < MIN_VALID_DISTANCE_CM || measured > MAX_VALID_DISTANCE_CM) return -1;
  return measured;
}

// Median of the valid pings in the last DISTANCE_WINDOW_SIZE samples.
int getFilteredDistance() {
  distanceWindow[distanceWindowIndex] = getDistance();
  distanceWindowIndex = (distanceWindowIndex + 1) % DISTANCE_WINDOW_SIZE;

  int valid[DISTANCE_WINDOW_SIZE];
  uint8_t count = 0;
  for (uint8_t i = 0; i < DISTANCE_WINDOW_SIZE; i++) {
    if (distanceWindow[i] >= 0) valid[count++] = distanceWindow[i];
  }
  if (count < MIN_VALID_SAMPLES) return -1;

  for (uint8_t i = 1; i < count; i++) {  // insertion sort (tiny set)
    int value = valid[i];
    int j = i - 1;
    while (j >= 0 && valid[j] > value) {
      valid[j + 1] = valid[j];
      j--;
    }
    valid[j + 1] = value;
  }
  return valid[count / 2];
}

void setPump(bool on) {
  if (on != pumpCommandedOn) lastPumpSwitchAt = millis();
  pumpCommandedOn = on;
  digitalWrite(RELAY, on ? LOW : HIGH); // Active-low relay module
}

// Distance to display: fresh (cached=false), recent cached (cached=true), or -1.
int displayDistance(bool &cached) {
  cached = false;
  if (distance >= 0) return distance;
  if (lastValidDistance >= 0 && millis() - lastValidDistanceAt <= CACHED_DISPLAY_MS) {
    cached = true;
    return lastValidDistance;
  }
  return -1;
}

void printStatus() {
  bool cached;
  int shown = displayDistance(cached);

  // These first two serial lines mirror the two LCD rows.
  Serial.print("Distance: ");
  if (shown >= 0) {
    Serial.print(shown);
    Serial.println(cached ? " cm*" : " cm");
  } else {
    Serial.println("NO ECHO");
  }
  Serial.print("Flow:"); Serial.print(flowRate, 2); Serial.println("L/m");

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
    } else if (distance < 0) {
      setPump(false);
      Serial.println("ERROR: NO LEVEL SENSOR; PUMP OFF");
    } else if (distance <= FULL_DISTANCE) {
      setPump(false);
      Serial.println("ERROR: TANK FULL; PUMP OFF");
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

void updateControl(unsigned long now) {
  if (distance < 0) {
    emptyLevelSamples = 0;
    fullLevelSamples = 0;
    if (consecutiveInvalidSamples < INVALID_SAMPLES_BEFORE_STOP) consecutiveInvalidSamples++;
    if (consecutiveInvalidSamples >= INVALID_SAMPLES_BEFORE_STOP) {
      setPump(false);  // sustained sensor loss: fail safe (any mode)
    }
    return;
  }

  consecutiveInvalidSamples = 0;
  if (distance >= EMPTY_DISTANCE) {
    fullLevelSamples = 0;
    if (emptyLevelSamples < REQUIRED_CONTROL_SAMPLES) emptyLevelSamples++;
    if (!remoteControl && !pumpCommandedOn &&
        emptyLevelSamples >= REQUIRED_CONTROL_SAMPLES &&
        now - lastPumpSwitchAt >= MIN_PUMP_SWITCH_MS) {
      setPump(true);
    }
  } else if (distance <= FULL_DISTANCE) {
    emptyLevelSamples = 0;
    if (fullLevelSamples < REQUIRED_CONTROL_SAMPLES) fullLevelSamples++;
    if (fullLevelSamples >= REQUIRED_CONTROL_SAMPLES) {
      setPump(false);  // full-tank stop (any mode, not rate limited)
    }
  } else {
    emptyLevelSamples = 0;  // between thresholds: hold current state
    fullLevelSamples = 0;
  }
}

void lcdPrintRow(uint8_t row, const char *text) {
  // Overwrite the full row instead of lcd.clear() to avoid flicker.
  char padded[17];
  snprintf(padded, sizeof(padded), "%-16s", text);
  lcd.setCursor(0, row);
  lcd.print(padded);
}

void updateLcd() {
  char line[17];
  bool cached;
  int shown = displayDistance(cached);
  if (shown >= 0) snprintf(line, sizeof(line), "Distance:%d cm%s", shown, cached ? "*" : "");
  else snprintf(line, sizeof(line), "Distance:NO ECHO");
  lcdPrintRow(0, line);

  char flowText[8];
  dtostrf(flowRate, 1, 1, flowText);
  snprintf(line, sizeof(line), "Flow:%sL/m %s", flowText, pumpCommandedOn ? "ON" : "OFF");
  lcdPrintRow(1, line);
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
  lcdPrintRow(0, "Water System v2");
  lcdPrintRow(1, "Starting...");
  lastUpdate = millis();
}

void loop() {
  unsigned long now = millis();
  if (now - lastDistanceReadAt >= DISTANCE_INTERVAL_MS) {
    lastDistanceReadAt = now;
    distance = getFilteredDistance();
    if (distance >= 0) {
      lastValidDistance = distance;
      lastValidDistanceAt = now;
    }
    updateControl(now);
  }

  handleSerial();

  now = millis();
  unsigned long elapsed = now - lastUpdate;
  if (elapsed >= 1000) {
    noInterrupts();
    unsigned long pulses = pulseCount;
    pulseCount = 0;
    interrupts();
    // Scale by the real window length so loop jitter does not skew flow.
    flowRate = (pulses * 1000.0 / elapsed) / FLOW_PULSES_PER_L_MIN;
    lastUpdate = now;
    printStatus();
    updateLcd();
  }
}
