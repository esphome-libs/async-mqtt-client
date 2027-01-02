#include "AsyncMqttClient.hpp"

#if defined(ESP8266) && ASYNC_TCP_SSL_ENABLED && ASYNC_TCP_SSL_BEARSSL
#include <bearssl/bearssl_x509.h>

namespace {
constexpr int MQTT_TLS_IN_BUF_SIZE = 4421;
constexpr int MQTT_TLS_OUT_BUF_SIZE = 1349;

// Without pins any server certificate is accepted, as with axTLS
SSL_CTX_PARAMS makeSslParams(const uint8_t* fingerprint) {
  SSL_CTX_PARAMS sslParams{};
  sslParams.use_insecure = true;
  sslParams.use_fingerprint = fingerprint != nullptr;
  sslParams.iobuf_in_size = MQTT_TLS_IN_BUF_SIZE;
  sslParams.iobuf_out_size = MQTT_TLS_OUT_BUF_SIZE;
  if (fingerprint != nullptr) memcpy(sslParams.fingerprint, fingerprint, SHA1_SIZE);
  return sslParams;
}
}
#endif

namespace {
// Writes the parts of one packet, which must add up to packetSize. On ESP8266 a small packet goes out in one write, so
// that lwIP can size its buffer to it. The parts of a larger one are flagged MORE, or Nagle could hold the rest until the
// broker acknowledges the first.
class PacketWriter {
 public:
  PacketWriter(AsyncClient* client, size_t packetSize) : _client(client), _size(packetSize) {}

  // Returns false when the transport did not take everything
  bool add(const char* data, size_t len) {
    if (len == 0) return true;
#if defined(ESP8266)
    size_t pos = _added;
    _added += len;
    if (_size <= sizeof(_buffer)) {
      memcpy(_buffer + pos, data, len);
      if (_added < _size) return true;
      data = _buffer;
      len = _size;
    }
    // The ESP8266 transport keeps a reference to the data unless asked to copy it
    size_t taken = _client->add(data, len, ASYNC_WRITE_FLAG_COPY | (_added < _size ? ASYNC_WRITE_FLAG_MORE : 0));
#else
    size_t taken = _client->add(data, len);
#endif
    _written += taken;
    return taken == len;
  }

  // Bytes the transport has taken
  size_t written() const { return _written; }

 private:
  AsyncClient* _client;
  size_t _size;
  size_t _written{0};
#if defined(ESP8266)
  size_t _added{0};
  char _buffer[128];  // fits a usual state topic with its value
#endif
};
}  // namespace

AsyncMqttClient::AsyncMqttClient()
: _connected(false)
, _connectPacketNotEnoughSpace(false)
, _disconnectOnPoll(false)
, _tlsBadFingerprint(false)
, _lastClientActivity(0)
, _lastServerActivity(0)
, _lastPingRequestTime(0)
, _host(nullptr)
, _useIp(false)
#if ASYNC_TCP_SSL_ENABLED
, _secure(false)
#endif
, _port(0)
, _keepAlive(15)
, _cleanSession(true)
, _clientId(nullptr)
, _username(nullptr)
, _password(nullptr)
, _willTopic(nullptr)
, _willPayload(nullptr)
, _willPayloadLength(0)
, _willQos(0)
, _willRetain(false)
, _parsingInformation { .bufferState = AsyncMqttClientInternals::BufferState::NONE }
, _currentParsedPacket(nullptr)
, _remainingLengthBufferPosition(0)
, _nextPacketId(1) {
  _client.onConnect([](void* obj, AsyncClient* c) { (static_cast<AsyncMqttClient*>(obj))->_onConnect(c); }, this);
  _client.onDisconnect([](void* obj, AsyncClient* c) { (static_cast<AsyncMqttClient*>(obj))->_onDisconnect(c); }, this);
  _client.onError([](void* obj, AsyncClient* c, int8_t error) { (static_cast<AsyncMqttClient*>(obj))->_onError(c, error); }, this);
  _client.onTimeout([](void* obj, AsyncClient* c, uint32_t time) { (static_cast<AsyncMqttClient*>(obj))->_onTimeout(c, time); }, this);
  _client.onAck([](void* obj, AsyncClient* c, size_t len, uint32_t time) { (static_cast<AsyncMqttClient*>(obj))->_onAck(c, len, time); }, this);
  _client.onData([](void* obj, AsyncClient* c, void* data, size_t len) { (static_cast<AsyncMqttClient*>(obj))->_onData(c, static_cast<uint8_t*>(data), len); }, this);
  _client.onPoll([](void* obj, AsyncClient* c) { (static_cast<AsyncMqttClient*>(obj))->_onPoll(c); }, this);

#ifdef ESP32
  sprintf(_generatedClientId, "esp32-%06llx", ESP.getEfuseMac());
  _xSemaphore = xSemaphoreCreateMutex();
#elif defined(ESP8266)
  sprintf(_generatedClientId, "esp8266-%06x", ESP.getChipId());
#elif defined(LIBRETINY)
  sprintf(_generatedClientId, "%s-%06llx", lt_cpu_get_model_code(), lt_cpu_get_mac_id());
  _xSemaphore = xSemaphoreCreateMutex();
#endif
  _clientId = _generatedClientId;

  setMaxTopicLength(128);
}

AsyncMqttClient::~AsyncMqttClient() {
  delete _currentParsedPacket;
  delete[] _parsingInformation.topicBuffer;
#if defined(ESP32) || defined(LIBRETINY)
  vSemaphoreDelete(_xSemaphore);
#endif
}

AsyncMqttClient& AsyncMqttClient::setKeepAlive(uint16_t keepAlive) {
  _keepAlive = keepAlive;
  return *this;
}

AsyncMqttClient& AsyncMqttClient::setClientId(const char* clientId) {
  _clientId = clientId;
  return *this;
}

AsyncMqttClient& AsyncMqttClient::setCleanSession(bool cleanSession) {
  _cleanSession = cleanSession;
  return *this;
}

AsyncMqttClient& AsyncMqttClient::setMaxTopicLength(uint16_t maxTopicLength) {
  _parsingInformation.maxTopicLength = maxTopicLength;
  delete[] _parsingInformation.topicBuffer;
  _parsingInformation.topicBuffer = new char[maxTopicLength + 1];
  return *this;
}

AsyncMqttClient& AsyncMqttClient::setCredentials(const char* username, const char* password) {
  _username = username;
  _password = password;
  return *this;
}

AsyncMqttClient& AsyncMqttClient::setWill(const char* topic, uint8_t qos, bool retain, const char* payload, size_t length) {
  _willTopic = topic;
  _willQos = qos;
  _willRetain = retain;
  _willPayload = payload;
  _willPayloadLength = length;
  return *this;
}

AsyncMqttClient& AsyncMqttClient::setServer(IPAddress ip, uint16_t port) {
  _useIp = true;
  _ip = ip;
  _port = port;
  return *this;
}

AsyncMqttClient& AsyncMqttClient::setServer(const char* host, uint16_t port) {
  _useIp = false;
  _host = host;
  _port = port;
  return *this;
}

#if ASYNC_TCP_SSL_ENABLED
AsyncMqttClient& AsyncMqttClient::setSecure(bool secure) {
  _secure = secure;
  return *this;
}

AsyncMqttClient& AsyncMqttClient::addServerFingerprint(const uint8_t* fingerprint) {
  std::array<uint8_t, SHA1_SIZE> newFingerprint;
  memcpy(newFingerprint.data(), fingerprint, SHA1_SIZE);
  _secureServerFingerprints.push_back(newFingerprint);
  return *this;
}
#endif

AsyncMqttClient& AsyncMqttClient::onConnect(AsyncMqttClientInternals::OnConnectUserCallback callback) {
  _onConnectUserCallbacks.push_back(callback);
  return *this;
}

AsyncMqttClient& AsyncMqttClient::onDisconnect(AsyncMqttClientInternals::OnDisconnectUserCallback callback) {
  _onDisconnectUserCallbacks.push_back(callback);
  return *this;
}

AsyncMqttClient& AsyncMqttClient::onSubscribe(AsyncMqttClientInternals::OnSubscribeUserCallback callback) {
  _onSubscribeUserCallbacks.push_back(callback);
  return *this;
}

AsyncMqttClient& AsyncMqttClient::onUnsubscribe(AsyncMqttClientInternals::OnUnsubscribeUserCallback callback) {
  _onUnsubscribeUserCallbacks.push_back(callback);
  return *this;
}

AsyncMqttClient& AsyncMqttClient::onMessage(AsyncMqttClientInternals::OnMessageUserCallback callback) {
  _onMessageUserCallbacks.push_back(callback);
  return *this;
}

AsyncMqttClient& AsyncMqttClient::onPublish(AsyncMqttClientInternals::OnPublishUserCallback callback) {
  _onPublishUserCallbacks.push_back(callback);
  return *this;
}

void AsyncMqttClient::_freeCurrentParsedPacket() {
  delete _currentParsedPacket;
  _currentParsedPacket = nullptr;
}

void AsyncMqttClient::_clear() {
  _disconnecting = false;
  _lastPingRequestTime = 0;
  _connected = false;
  _disconnectOnPoll = false;
  _connectPacketNotEnoughSpace = false;
  _tlsBadFingerprint = false;
  _freeCurrentParsedPacket();

  _pendingPubRels.clear();
  _pendingPubRels.shrink_to_fit();

  _toSendAcks.clear();
  _toSendAcks.shrink_to_fit();

  _nextPacketId = 1;
  _parsingInformation.bufferState = AsyncMqttClientInternals::BufferState::NONE;
}

/* TCP */
void AsyncMqttClient::_onConnect(AsyncClient* client) {
  (void)client;

#if ASYNC_TCP_SSL_ENABLED && !(defined(ESP8266) && ASYNC_TCP_SSL_BEARSSL)
  if (_secure && _secureServerFingerprints.size() > 0) {
    SSL* clientSsl = _client.getSSL();

    bool sslFoundFingerprint = false;
    for (std::array<uint8_t, SHA1_SIZE> fingerprint : _secureServerFingerprints) {
      if (ssl_match_fingerprint(clientSsl, fingerprint.data()) == SSL_OK) {
        sslFoundFingerprint = true;
        break;
      }
    }

    if (!sslFoundFingerprint) {
      _tlsBadFingerprint = true;
      _client.close(true);
      return;
    }
  }
#endif

  char fixedHeader[5];
  fixedHeader[0] = AsyncMqttClientInternals::PacketType.CONNECT;
  fixedHeader[0] = fixedHeader[0] << 4;
  fixedHeader[0] = fixedHeader[0] | AsyncMqttClientInternals::HeaderFlag.CONNECT_RESERVED;

  uint16_t protocolNameLength = 4;
  char protocolNameLengthBytes[2];
  protocolNameLengthBytes[0] = protocolNameLength >> 8;
  protocolNameLengthBytes[1] = protocolNameLength & 0xFF;

  char protocolLevel[1];
  protocolLevel[0] = 0x04;

  char connectFlags[1];
  connectFlags[0] = 0;
  if (_cleanSession) connectFlags[0] |= AsyncMqttClientInternals::ConnectFlag.CLEAN_SESSION;
  if (_username != nullptr) connectFlags[0] |= AsyncMqttClientInternals::ConnectFlag.USERNAME;
  if (_password != nullptr) connectFlags[0] |= AsyncMqttClientInternals::ConnectFlag.PASSWORD;
  if (_willTopic != nullptr) {
    connectFlags[0] |= AsyncMqttClientInternals::ConnectFlag.WILL;
    if (_willRetain) connectFlags[0] |= AsyncMqttClientInternals::ConnectFlag.WILL_RETAIN;
    switch (_willQos) {
      case 0:
        connectFlags[0] |= AsyncMqttClientInternals::ConnectFlag.WILL_QOS0;
        break;
      case 1:
        connectFlags[0] |= AsyncMqttClientInternals::ConnectFlag.WILL_QOS1;
        break;
      case 2:
        connectFlags[0] |= AsyncMqttClientInternals::ConnectFlag.WILL_QOS2;
        break;
    }
  }

  char keepAliveBytes[2];
  keepAliveBytes[0] = _keepAlive >> 8;
  keepAliveBytes[1] = _keepAlive & 0xFF;

  uint16_t clientIdLength = strlen(_clientId);
  char clientIdLengthBytes[2];
  clientIdLengthBytes[0] = clientIdLength >> 8;
  clientIdLengthBytes[1] = clientIdLength & 0xFF;

  // Optional fields
  uint16_t willTopicLength = 0;
  char willTopicLengthBytes[2];
  uint16_t willPayloadLength = _willPayloadLength;
  char willPayloadLengthBytes[2];
  if (_willTopic != nullptr) {
    willTopicLength = strlen(_willTopic);
    willTopicLengthBytes[0] = willTopicLength >> 8;
    willTopicLengthBytes[1] = willTopicLength & 0xFF;

    if (_willPayload != nullptr && willPayloadLength == 0) willPayloadLength = strlen(_willPayload);

    willPayloadLengthBytes[0] = willPayloadLength >> 8;
    willPayloadLengthBytes[1] = willPayloadLength & 0xFF;
  }

  uint16_t usernameLength = 0;
  char usernameLengthBytes[2];
  if (_username != nullptr) {
    usernameLength = strlen(_username);
    usernameLengthBytes[0] = usernameLength >> 8;
    usernameLengthBytes[1] = usernameLength & 0xFF;
  }

  uint16_t passwordLength = 0;
  char passwordLengthBytes[2];
  if (_password != nullptr) {
    passwordLength = strlen(_password);
    passwordLengthBytes[0] = passwordLength >> 8;
    passwordLengthBytes[1] = passwordLength & 0xFF;
  }

  uint32_t remainingLength = 2 + protocolNameLength + 1 + 1 + 2 + 2 + clientIdLength;  // always present
  if (_willTopic != nullptr) remainingLength += 2 + willTopicLength + 2 + willPayloadLength;
  if (_username != nullptr) remainingLength += 2 + usernameLength;
  if (_password != nullptr) remainingLength += 2 + passwordLength;
  uint8_t remainingLengthLength = AsyncMqttClientInternals::Helpers::encodeRemainingLength(remainingLength, fixedHeader + 1);

  uint32_t neededSpace = 1 + remainingLengthLength;
  neededSpace += 2;
  neededSpace += protocolNameLength;
  neededSpace += 1;
  neededSpace += 1;
  neededSpace += 2;
  neededSpace += 2;
  neededSpace += clientIdLength;
  if (_willTopic != nullptr) {
    neededSpace += 2;
    neededSpace += willTopicLength;

    neededSpace += 2;
    if (_willPayload != nullptr) neededSpace += willPayloadLength;
  }
  if (_username != nullptr) {
    neededSpace += 2;
    neededSpace += usernameLength;
  }
  if (_password != nullptr) {
    neededSpace += 2;
    neededSpace += passwordLength;
  }

  SEMAPHORE_TAKE();
  if (_client.space() < neededSpace) {
    _connectPacketNotEnoughSpace = true;
    _client.close(true);
    SEMAPHORE_GIVE();
    return;
  }

  PacketWriter packet(&_client, neededSpace);
  packet.add(fixedHeader, 1 + remainingLengthLength);

  // Using a sendbuffer to fix bug setwill on SSL not working
  char sendbuffer[12];
  sendbuffer[0] = protocolNameLengthBytes[0];
  sendbuffer[1] = protocolNameLengthBytes[1];

  sendbuffer[2] = 'M';
  sendbuffer[3] = 'Q';
  sendbuffer[4] = 'T';
  sendbuffer[5] = 'T';

  sendbuffer[6] = protocolLevel[0];
  sendbuffer[7] = connectFlags[0];
  sendbuffer[8] = keepAliveBytes[0];
  sendbuffer[9] = keepAliveBytes[1];
  sendbuffer[10] = clientIdLengthBytes[0];
  sendbuffer[11] = clientIdLengthBytes[1];

  packet.add(sendbuffer, 12);

  packet.add(_clientId, clientIdLength);
  if (_willTopic != nullptr) {
    packet.add(willTopicLengthBytes, 2);
    packet.add(_willTopic, willTopicLength);

    packet.add(willPayloadLengthBytes, 2);
    if (_willPayload != nullptr) packet.add(_willPayload, willPayloadLength);
  }
  if (_username != nullptr) {
    packet.add(usernameLengthBytes, 2);
    packet.add(_username, usernameLength);
  }
  if (_password != nullptr) {
    packet.add(passwordLengthBytes, 2);
    packet.add(_password, passwordLength);
  }
#if defined(ESP8266)
  // Close now instead of waiting for an answer that never comes. A write that tore the connection down has done so.
  if (packet.written() != neededSpace && _client.connected()) {
    _connectPacketNotEnoughSpace = true;
    _client.close(true);
    SEMAPHORE_GIVE();
    return;
  }
#endif
  _client.send();
  _lastClientActivity = millis();
  SEMAPHORE_GIVE();
}

void AsyncMqttClient::_onDisconnect(AsyncClient* client) {
  // A callback run while parsing closed the transport (every transport's close(true) calls
  // back at once); finish after parsing unwinds
  if (_parsing) {
    _disconnectDeferred = true;
    return;
  }
  (void)client;
  AsyncMqttClientDisconnectReason reason;

  if (_connectPacketNotEnoughSpace) {
    reason = AsyncMqttClientDisconnectReason::ESP8266_NOT_ENOUGH_SPACE;
  } else if (_tlsBadFingerprint) {
    reason = AsyncMqttClientDisconnectReason::TLS_BAD_FINGERPRINT;
  } else {
    reason = AsyncMqttClientDisconnectReason::TCP_DISCONNECTED;
  }

  _clear();

  for (auto callback : _onDisconnectUserCallbacks) callback(reason);
}

void AsyncMqttClient::_onError(AsyncClient* client, int8_t error) {
  (void)client;
#if defined(ESP8266) && ASYNC_TCP_SSL_ENABLED && ASYNC_TCP_SSL_BEARSSL
  // The pin verifier rejects a certificate with BR_ERR_X509_NOT_TRUSTED
  if (_secure && !_secureServerFingerprints.empty() && error == BR_ERR_X509_NOT_TRUSTED) {
    _tlsBadFingerprint = true;
    _fingerprintIndex = (_fingerprintIndex + 1) % _secureServerFingerprints.size();
  }
#else
  (void)error;
#endif
  // _onDisconnect called anyway
}

void AsyncMqttClient::_onTimeout(AsyncClient* client, uint32_t time) {
  (void)client;
  (void)time;
  // disconnection will be handled by ping/pong management
}

void AsyncMqttClient::_onAck(AsyncClient* client, size_t len, uint32_t time) {
  (void)client;
  (void)len;
  (void)time;
}

void AsyncMqttClient::_onData(AsyncClient* client, uint8_t* data, size_t len) {
  size_t currentBytePosition = 0;
  // The transport hands over the rest of a received chain after a callback closed it. state() is 0
  // then on every transport; connected() is false in CLOSE_WAIT, disconnected() varies.
  if (client->state() == 0) return;
  _parsing = true;
  uint8_t currentByte;
  do {
    switch (_parsingInformation.bufferState) {
      case AsyncMqttClientInternals::BufferState::NONE:
        currentByte = data[currentBytePosition++];
        _parsingInformation.packetType = currentByte >> 4;
        _parsingInformation.packetFlags = (currentByte << 4) >> 4;
        _parsingInformation.bufferState = AsyncMqttClientInternals::BufferState::REMAINING_LENGTH;
        _lastServerActivity = millis();
        switch (_parsingInformation.packetType) {
          case AsyncMqttClientInternals::PacketType.CONNACK:
            _currentParsedPacket = new AsyncMqttClientInternals::ConnAckPacket(&_parsingInformation, std::bind(&AsyncMqttClient::_onConnAck, this, std::placeholders::_1, std::placeholders::_2));
            break;
          case AsyncMqttClientInternals::PacketType.PINGRESP:
            _currentParsedPacket = new AsyncMqttClientInternals::PingRespPacket(&_parsingInformation, std::bind(&AsyncMqttClient::_onPingResp, this));
            break;
          case AsyncMqttClientInternals::PacketType.SUBACK:
            _currentParsedPacket = new AsyncMqttClientInternals::SubAckPacket(&_parsingInformation, std::bind(&AsyncMqttClient::_onSubAck, this, std::placeholders::_1, std::placeholders::_2));
            break;
          case AsyncMqttClientInternals::PacketType.UNSUBACK:
            _currentParsedPacket = new AsyncMqttClientInternals::UnsubAckPacket(&_parsingInformation, std::bind(&AsyncMqttClient::_onUnsubAck, this, std::placeholders::_1));
            break;
          case AsyncMqttClientInternals::PacketType.PUBLISH:
            _currentParsedPacket = new AsyncMqttClientInternals::PublishPacket(&_parsingInformation, std::bind(&AsyncMqttClient::_onMessage, this, std::placeholders::_1, std::placeholders::_2, std::placeholders::_3, std::placeholders::_4, std::placeholders::_5, std::placeholders::_6, std::placeholders::_7, std::placeholders::_8, std::placeholders::_9), std::bind(&AsyncMqttClient::_onPublish, this, std::placeholders::_1, std::placeholders::_2));
            break;
          case AsyncMqttClientInternals::PacketType.PUBREL:
            _currentParsedPacket = new AsyncMqttClientInternals::PubRelPacket(&_parsingInformation, std::bind(&AsyncMqttClient::_onPubRel, this, std::placeholders::_1));
            break;
          case AsyncMqttClientInternals::PacketType.PUBACK:
            _currentParsedPacket = new AsyncMqttClientInternals::PubAckPacket(&_parsingInformation, std::bind(&AsyncMqttClient::_onPubAck, this, std::placeholders::_1));
            break;
          case AsyncMqttClientInternals::PacketType.PUBREC:
            _currentParsedPacket = new AsyncMqttClientInternals::PubRecPacket(&_parsingInformation, std::bind(&AsyncMqttClient::_onPubRec, this, std::placeholders::_1));
            break;
          case AsyncMqttClientInternals::PacketType.PUBCOMP:
            _currentParsedPacket = new AsyncMqttClientInternals::PubCompPacket(&_parsingInformation, std::bind(&AsyncMqttClient::_onPubComp, this, std::placeholders::_1));
            break;
          default:
            break;
        }
        break;
      case AsyncMqttClientInternals::BufferState::REMAINING_LENGTH:
        currentByte = data[currentBytePosition++];
        _remainingLengthBuffer[_remainingLengthBufferPosition++] = currentByte;
        if (currentByte >> 7 == 0) {
          _parsingInformation.remainingLength = AsyncMqttClientInternals::Helpers::decodeRemainingLength(_remainingLengthBuffer);
          _remainingLengthBufferPosition = 0;
          if (_parsingInformation.remainingLength > 0) {
            _parsingInformation.bufferState = AsyncMqttClientInternals::BufferState::VARIABLE_HEADER;
          } else {
            // PINGRESP is a special case where it has no variable header, so the packet ends right here
            _parsingInformation.bufferState = AsyncMqttClientInternals::BufferState::NONE;
            _onPingResp();
          }
        }
        break;
      case AsyncMqttClientInternals::BufferState::VARIABLE_HEADER:
        _currentParsedPacket->parseVariableHeader(data, len, &currentBytePosition);
        break;
      case AsyncMqttClientInternals::BufferState::PAYLOAD:
        _currentParsedPacket->parsePayload(data, len, &currentBytePosition);
        break;
      default:
        currentBytePosition = len;
    }
  } while (currentBytePosition != len && !_disconnectDeferred);
  _parsing = false;
  if (_disconnectDeferred) {
    _disconnectDeferred = false;
    _onDisconnect(client);
  }
}

void AsyncMqttClient::_onPoll(AsyncClient* client) {
  if (!_connected) return;
  // How long a DISCONNECT may wait to be queued, then for the broker to close
  static constexpr uint32_t DISCONNECT_WAIT_MS = 5000;
  // First, so keepalive cannot restart the wait; nothing else is written meanwhile
  if (_disconnecting) {
    if (millis() - _lastClientActivity >= DISCONNECT_WAIT_MS) {
      disconnect(true);
    } else if (_disconnectOnPoll) {
      _sendDisconnect();
    }
    return;
  }

  if (_keepAlive == 0) {
    // Keepalive off (MQTT 3.1.1, 3.1.2.10): no pings and no ping timeout
  // if there is too much time the client has sent a ping request without a response, disconnect client to avoid half open connections
  } else if (_lastPingRequestTime != 0 && (millis() - _lastPingRequestTime) >= (_keepAlive * 1000 * 2)) {
    disconnect();
    return;
  // send ping to ensure the server will receive at least one message inside keepalive window
  } else if (_lastPingRequestTime == 0 && (millis() - _lastClientActivity) >= (_keepAlive * 1000 * 0.7)) {
    _sendPing();

  // send ping to verify if the server is still there (ensure this is not a half connection)
  } else if (_connected && _lastPingRequestTime == 0 && (millis() - _lastServerActivity) >= (_keepAlive * 1000 * 0.7)) {
    _sendPing();
  }


  // handle to send ack packets

  _sendAcks();
}

/* MQTT */
void AsyncMqttClient::_onPingResp() {
  _freeCurrentParsedPacket();
  _lastPingRequestTime = 0;
}

void AsyncMqttClient::_onConnAck(bool sessionPresent, uint8_t connectReturnCode) {
  (void)sessionPresent;
  _freeCurrentParsedPacket();

  if (connectReturnCode == 0) {
    _connected = true;
    for (auto callback : _onConnectUserCallbacks) callback(sessionPresent);
  } else {
    // Callbacks are handled by the ondisconnect function which is called from the AsyncTcp lib
  }
}

void AsyncMqttClient::_onSubAck(uint16_t packetId, char status) {
  _freeCurrentParsedPacket();

  for (auto callback : _onSubscribeUserCallbacks) callback(packetId, status);
}

void AsyncMqttClient::_onUnsubAck(uint16_t packetId) {
  _freeCurrentParsedPacket();

  for (auto callback : _onUnsubscribeUserCallbacks) callback(packetId);
}

void AsyncMqttClient::_onMessage(char* topic, char* payload, uint8_t qos, bool dup, bool retain, size_t len, size_t index, size_t total, uint16_t packetId) {
  bool notifyPublish = true;

  if (qos == 2) {
    for (AsyncMqttClientInternals::PendingPubRel pendingPubRel : _pendingPubRels) {
      if (pendingPubRel.packetId == packetId) {
        notifyPublish = false;
        break;
      }
    }
  }

  if (notifyPublish) {
    AsyncMqttClientMessageProperties properties;
    properties.qos = qos;
    properties.dup = dup;
    properties.retain = retain;

    for (auto callback : _onMessageUserCallbacks) callback(topic, payload, properties, len, index, total);
  }
}

void AsyncMqttClient::_onPublish(uint16_t packetId, uint8_t qos) {
  AsyncMqttClientInternals::PendingAck pendingAck;

  if (qos == 1) {
    pendingAck.packetType = AsyncMqttClientInternals::PacketType.PUBACK;
    pendingAck.headerFlag = AsyncMqttClientInternals::HeaderFlag.PUBACK_RESERVED;
    pendingAck.packetId = packetId;
    _toSendAcks.push_back(pendingAck);
  } else if (qos == 2) {
    pendingAck.packetType = AsyncMqttClientInternals::PacketType.PUBREC;
    pendingAck.headerFlag = AsyncMqttClientInternals::HeaderFlag.PUBREC_RESERVED;
    pendingAck.packetId = packetId;
    _toSendAcks.push_back(pendingAck);

    bool pubRelAwaiting = false;
    for (AsyncMqttClientInternals::PendingPubRel pendingPubRel : _pendingPubRels) {
      if (pendingPubRel.packetId == packetId) {
        pubRelAwaiting = true;
        break;
      }
    }

    if (!pubRelAwaiting) {
      AsyncMqttClientInternals::PendingPubRel pendingPubRel;
      pendingPubRel.packetId = packetId;
      _pendingPubRels.push_back(pendingPubRel);
    }

    _sendAcks();
  }

  _freeCurrentParsedPacket();
}

void AsyncMqttClient::_onPubRel(uint16_t packetId) {
  _freeCurrentParsedPacket();

  AsyncMqttClientInternals::PendingAck pendingAck;
  pendingAck.packetType = AsyncMqttClientInternals::PacketType.PUBCOMP;
  pendingAck.headerFlag = AsyncMqttClientInternals::HeaderFlag.PUBCOMP_RESERVED;
  pendingAck.packetId = packetId;
  _toSendAcks.push_back(pendingAck);

  for (size_t i = 0; i < _pendingPubRels.size(); i++) {
    if (_pendingPubRels[i].packetId == packetId) {
      _pendingPubRels.erase(_pendingPubRels.begin() + i);
      _pendingPubRels.shrink_to_fit();
    }
  }

  _sendAcks();
}

void AsyncMqttClient::_onPubAck(uint16_t packetId) {
  _freeCurrentParsedPacket();

  for (auto callback : _onPublishUserCallbacks) callback(packetId);
}

void AsyncMqttClient::_onPubRec(uint16_t packetId) {
  _freeCurrentParsedPacket();

  AsyncMqttClientInternals::PendingAck pendingAck;
  pendingAck.packetType = AsyncMqttClientInternals::PacketType.PUBREL;
  pendingAck.headerFlag = AsyncMqttClientInternals::HeaderFlag.PUBREL_RESERVED;
  pendingAck.packetId = packetId;
  _toSendAcks.push_back(pendingAck);

  _sendAcks();
}

void AsyncMqttClient::_onPubComp(uint16_t packetId) {
  _freeCurrentParsedPacket();

  for (auto callback : _onPublishUserCallbacks) callback(packetId);
}

void AsyncMqttClient::loop() {
#if defined(ESP8266) && ASYNC_TCP_SSL_ENABLED
  // Flushes TLS records between transport polls. ESP8266 only: other transports run
  // callbacks on their own task. Plain connections need no help, and a no-op
  // send() there would keep resetting the ack timeout.
  if (!_secure || !_client.connected()) return;
  _client.send();
  _onPoll(&_client);
  // _onPoll can close the connection
  if (_client.connected()) _client.send();
#endif
}

bool AsyncMqttClient::_sendPing() {
  char fixedHeader[2];
  fixedHeader[0] = AsyncMqttClientInternals::PacketType.PINGREQ;
  fixedHeader[0] = fixedHeader[0] << 4;
  fixedHeader[0] = fixedHeader[0] | AsyncMqttClientInternals::HeaderFlag.PINGREQ_RESERVED;
  fixedHeader[1] = 0;

  size_t neededSpace = 2;

  SEMAPHORE_TAKE(false);
  if (_client.space() < neededSpace) { SEMAPHORE_GIVE(); return false; }

  _client.add(fixedHeader, 2);
  _client.send();
  // A failed TLS write already tore the connection down and cleared the ping state
  if (!_connected) { SEMAPHORE_GIVE(); return false; }
  _lastClientActivity = millis();
  _lastPingRequestTime = millis();

  SEMAPHORE_GIVE();
  return true;
}

void AsyncMqttClient::_sendAcks() {
  // Nothing more goes out once a partial publish has stopped writes
  if (!_connected || _disconnecting) return;
  uint8_t neededAckSpace = 2 + 2;

  SEMAPHORE_TAKE();
  // In the order the messages came in (MQTT 3.1.1, 4.6)
  while (!_toSendAcks.empty() && _client.space() >= neededAckSpace) {
    AsyncMqttClientInternals::PendingAck pendingAck = _toSendAcks.front();

    char packet[4];
    packet[0] = pendingAck.packetType;
    packet[0] = packet[0] << 4;
    packet[0] = packet[0] | pendingAck.headerFlag;
    packet[1] = 2;
    packet[2] = pendingAck.packetId >> 8;
    packet[3] = pendingAck.packetId & 0xFF;

    _client.add(packet, sizeof(packet));
    _client.send();
    // A failed write can tear the connection down, which empties the queue
    if (!_connected) break;

    _toSendAcks.erase(_toSendAcks.begin());

    _lastClientActivity = millis();
  }
  _toSendAcks.shrink_to_fit();
  SEMAPHORE_GIVE();
}

bool AsyncMqttClient::_sendDisconnect() {
  // Callers skip an attempt already made: disconnect() checks _disconnecting, _onPoll() _disconnectOnPoll
  if (!_connected) return true;

  const uint8_t neededSpace = 2;

  SEMAPHORE_TAKE(false);

  if (_client.space() < neededSpace) { SEMAPHORE_GIVE(); return false; }

  char fixedHeader[2];
  fixedHeader[0] = AsyncMqttClientInternals::PacketType.DISCONNECT;
  fixedHeader[0] = fixedHeader[0] << 4;
  fixedHeader[0] = fixedHeader[0] | AsyncMqttClientInternals::HeaderFlag.DISCONNECT_RESERVED;
  fixedHeader[1] = 0;

#if defined(ESP8266)
  // Last segment: Nagle can hold it until the forced close. The transport keeps a pointer unless copied.
  _client.setNoDelay(true);
  const size_t added = _client.add(fixedHeader, neededSpace, ASYNC_WRITE_FLAG_COPY);
#else
  const size_t added = _client.add(fixedHeader, neededSpace);
#endif
  _client.send();
  // A failed write already tore the connection down, or deferred that while parsing
  if (!_connected || _disconnectDeferred) { SEMAPHORE_GIVE(); return true; }
  if (added != neededSpace) {
    if (added) _client.close(true);  // half a packet corrupts the stream
    SEMAPHORE_GIVE();
    return added != 0;  // nothing taken: retry from poll
  }
#if defined(ESP8266)
  // Wait for the broker to close (MQTT 3.1.1 3.14.4 lets it): mosquitto drops a DISCONNECT that
  // arrives with the client's FIN, and reconnecting first lets a session takeover drop it.
  // _onPoll() closes if the broker has not.
  _disconnecting = true;
  _lastClientActivity = millis();
#else
  _client.close(true);
#endif

  _disconnectOnPoll = false;

  SEMAPHORE_GIVE();
  return true;
}

uint16_t AsyncMqttClient::_getNextPacketId() {
  uint16_t nextPacketId = _nextPacketId;

  if (_nextPacketId == 65535) _nextPacketId = 0;  // 0 is forbidden
  _nextPacketId++;

  return nextPacketId;
}

bool AsyncMqttClient::connected() const {
  return _connected;
}

void AsyncMqttClient::connect() {
  if (_connected) return;

#if defined(ESP8266) && ASYNC_TCP_SSL_ENABLED && ASYNC_TCP_SSL_BEARSSL
  if (_secure) {
    const uint8_t* fingerprint = nullptr;
    if (!_secureServerFingerprints.empty()) {
      if (_fingerprintIndex >= _secureServerFingerprints.size()) _fingerprintIndex = 0;
      fingerprint = _secureServerFingerprints[_fingerprintIndex].data();
    }
    SSL_CTX_PARAMS sslParams = makeSslParams(fingerprint);
    _client.setSSLParams(sslParams);
  }
#endif

#if ASYNC_TCP_SSL_ENABLED
  if (_useIp) {
    _client.connect(_ip, _port, _secure);
  } else {
    _client.connect(_host, _port, _secure);
  }
#else
  if (_useIp) {
    _client.connect(_ip, _port);
  } else {
    _client.connect(_host, _port);
  }
#endif
}

void AsyncMqttClient::disconnect(bool force) {
  if (!_connected) return;

  if (force) {
    _client.close(true);
  } else if (!_disconnecting && !_sendDisconnect()) {
    // No room for DISCONNECT yet (e.g. right after a large publish): write nothing else and
    // retry from poll, up to DISCONNECT_WAIT_MS
    _disconnecting = true;
    _disconnectOnPoll = true;
    _lastClientActivity = millis();
  }
}

void AsyncMqttClient::abort() {
  // Sends the RST at once; _onDisconnect() follows when the transport reports it (deferred while parsing)
  _client.abort();
}

bool AsyncMqttClient::_finishPacket(size_t written, size_t neededSpace) {
#if defined(ESP8266)
  if (written != neededSpace) {
    // A partly queued packet corrupts the stream: stop writing and close
    // from the next poll, as this may run inside a message callback
    // A write that tore the connection down already ran _onDisconnect()
    if (written != 0 && _client.connected()) {
      _disconnecting = true;
      _lastClientActivity = millis();
      _client.close();
    }
    return false;
  }
#endif
  _client.send();
  _lastClientActivity = millis();
  return true;
}

// SUBSCRIBE and UNSUBSCRIBE differ only in the type and the QoS at the end
uint16_t AsyncMqttClient::_sendTopicPacket(uint8_t packetType, uint8_t flags, const char* topic, uint8_t qos) {
  if (!_connected || _disconnecting) return 0;

  char fixedHeader[5];
  fixedHeader[0] = (packetType << 4) | flags;

  uint16_t topicLength = strlen(topic);
  char topicLengthBytes[2];
  topicLengthBytes[0] = topicLength >> 8;
  topicLengthBytes[1] = topicLength & 0xFF;

  char qosByte[1];
  qosByte[0] = qos;
  const size_t qosLength = packetType == AsyncMqttClientInternals::PacketType.SUBSCRIBE ? 1 : 0;

  uint8_t remainingLengthLength = AsyncMqttClientInternals::Helpers::encodeRemainingLength(2 + 2 + topicLength + qosLength, fixedHeader + 1);

  const size_t neededSpace = 1 + remainingLengthLength + 2 + 2 + topicLength + qosLength;

  SEMAPHORE_TAKE(0);
  if (_client.space() < neededSpace) { SEMAPHORE_GIVE(); return 0; }

  uint16_t packetId = _getNextPacketId();
  char packetIdBytes[2];
  packetIdBytes[0] = packetId >> 8;
  packetIdBytes[1] = packetId & 0xFF;

  PacketWriter packet(&_client, neededSpace);
  // Stop at the first short write so no field is queued without the ones before it
  packet.add(fixedHeader, 1 + remainingLengthLength) && packet.add(packetIdBytes, 2) &&
    packet.add(topicLengthBytes, 2) && packet.add(topic, topicLength) && packet.add(qosByte, qosLength);
  const bool sent = _finishPacket(packet.written(), neededSpace);

  SEMAPHORE_GIVE();
  return sent ? packetId : 0;
}

uint16_t AsyncMqttClient::subscribe(const char* topic, uint8_t qos) {
  return _sendTopicPacket(AsyncMqttClientInternals::PacketType.SUBSCRIBE,
                          AsyncMqttClientInternals::HeaderFlag.SUBSCRIBE_RESERVED, topic, qos);
}

uint16_t AsyncMqttClient::unsubscribe(const char* topic) {
  return _sendTopicPacket(AsyncMqttClientInternals::PacketType.UNSUBSCRIBE,
                          AsyncMqttClientInternals::HeaderFlag.UNSUBSCRIBE_RESERVED, topic, 0);
}

uint16_t AsyncMqttClient::publish(const char* topic, uint8_t qos, bool retain, const char* payload, size_t length, bool dup, uint16_t message_id) {
  if (!_connected || _disconnecting) return 0;

  char fixedHeader[5];
  fixedHeader[0] = AsyncMqttClientInternals::PacketType.PUBLISH;
  fixedHeader[0] = fixedHeader[0] << 4;
  if (dup) fixedHeader[0] |= AsyncMqttClientInternals::HeaderFlag.PUBLISH_DUP;
  if (retain) fixedHeader[0] |= AsyncMqttClientInternals::HeaderFlag.PUBLISH_RETAIN;
  switch (qos) {
    case 0:
      fixedHeader[0] |= AsyncMqttClientInternals::HeaderFlag.PUBLISH_QOS0;
      break;
    case 1:
      fixedHeader[0] |= AsyncMqttClientInternals::HeaderFlag.PUBLISH_QOS1;
      break;
    case 2:
      fixedHeader[0] |= AsyncMqttClientInternals::HeaderFlag.PUBLISH_QOS2;
      break;
  }

  uint16_t topicLength = strlen(topic);
  char topicLengthBytes[2];
  topicLengthBytes[0] = topicLength >> 8;
  topicLengthBytes[1] = topicLength & 0xFF;

  uint32_t payloadLength = length;
  if (payload != nullptr && payloadLength == 0) payloadLength = strlen(payload);

  uint32_t remainingLength = 2 + topicLength + payloadLength;
  if (qos != 0) remainingLength += 2;
  uint8_t remainingLengthLength = AsyncMqttClientInternals::Helpers::encodeRemainingLength(remainingLength, fixedHeader + 1);

  size_t neededSpace = 0;
  neededSpace += 1 + remainingLengthLength;
  neededSpace += 2;
  neededSpace += topicLength;
  if (qos != 0) neededSpace += 2;
  if (payload != nullptr) neededSpace += payloadLength;

  SEMAPHORE_TAKE(0);
  if (_client.space() < neededSpace) { SEMAPHORE_GIVE(); return 0; }

  uint16_t packetId = 0;
  char packetIdBytes[2];
  if (qos != 0) {
    if (dup && message_id > 0) {
      packetId = message_id;
    } else {
      packetId = _getNextPacketId();
    }

    packetIdBytes[0] = packetId >> 8;
    packetIdBytes[1] = packetId & 0xFF;
  }

  // The fields share one TLS record: the transport only seals a record when it is full or on send()
  const struct {
    const char* data;
    size_t len;
  } fields[] = {{fixedHeader, 1u + remainingLengthLength},
                {topicLengthBytes, 2},
                {topic, topicLength},
                {packetIdBytes, qos != 0 ? 2u : 0u},
                {payload, payload != nullptr ? payloadLength : 0u}};
  // Stop at the first short write so no field is queued without the ones before it
  PacketWriter packet(&_client, neededSpace);
  for (const auto& field : fields) {
    if (!packet.add(field.data, field.len)) break;
  }
  const bool sent = _finishPacket(packet.written(), neededSpace);

  SEMAPHORE_GIVE();
  if (!sent) return 0;
  if (qos != 0) {
    return packetId;
  } else {
    return 1;
  }
}

const char* AsyncMqttClient::getClientId() {
  return _clientId;
}
