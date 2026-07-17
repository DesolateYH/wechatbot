package main

import (
	"encoding/xml"
	"fmt"
	"io/ioutil"
	"log"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/sbzhu/weworkapi_golang/wxbizmsgcrypt"
)

var (
	token          = "your_token"
	encodingAESKey = "your_encoding_aes_key"
	receiverId     = "your_corp_id"
)

type WXTextMsg struct {
	XMLName      xml.Name `xml:"xml"`
	ToUserName   string
	FromUserName string
	CreateTime   int64
	MsgType      string
	Content      string
	MsgId        int64
	AgentID      int64
}

func main() {
	r := gin.Default()

	r.GET("/", handleVerify)
	r.POST("/", handleMessage)

	r.Run(":8080")
}

func handleVerify(c *gin.Context) {
	wxcpt := wxbizmsgcrypt.NewWXBizMsgCrypt(token, encodingAESKey, receiverId, wxbizmsgcrypt.XmlType)
	echostr := c.Query("echostr")
	if echostr == "" {
		c.String(http.StatusBadRequest, "missing echostr")
		return
	}

	msgSignature := c.Query("msg_signature")
	timestamp := c.Query("timestamp")
	nonce := c.Query("nonce")

	echostrBytes, cryptErr := wxcpt.VerifyURL(msgSignature, timestamp, nonce, echostr)
	if cryptErr != nil {
		log.Printf("VerifyURL Error: %v\n", cryptErr)
		c.String(http.StatusBadRequest, "verify failed")
		return
	}

	c.String(http.StatusOK, string(echostrBytes))
}

func handleMessage(c *gin.Context) {
	wxcpt := wxbizmsgcrypt.NewWXBizMsgCrypt(token, encodingAESKey, receiverId, wxbizmsgcrypt.XmlType)

	msgSignature := c.Query("msg_signature")
	timestamp := c.Query("timestamp")
	nonce := c.Query("nonce")

	body, err := ioutil.ReadAll(c.Request.Body)
	if err != nil {
		log.Printf("Read body error: %v\n", err)
		c.String(http.StatusBadRequest, "read body error")
		return
	}

	msg, cryptErr := wxcpt.DecryptMsg(msgSignature, timestamp, nonce, body)
	if cryptErr != nil {
		log.Printf("DecryptMsg Error: %v\n", cryptErr)
		c.String(http.StatusBadRequest, "decrypt message failed")
		return
	}

	var wxTextMsg WXTextMsg
	err = xml.Unmarshal(msg, &wxTextMsg)
	if err != nil {
		log.Printf("Unmarshal Error: %v\n", err)
		c.String(http.StatusBadRequest, "unmarshal message failed")
		return
	}

	// 处理消息
	fmt.Printf("Received message: %+v\n", wxTextMsg)

	// 构造回复消息
	replyMsg := fmt.Sprintf(`<xml>
        <ToUserName><![CDATA[%s]]></ToUserName>
        <FromUserName><![CDATA[%s]]></FromUserName>
        <CreateTime>%d</CreateTime>
        <MsgType><![CDATA[text]]></MsgType>
        <Content><![CDATA[你好，这是自动回复]]></Content>
    </xml>`, wxTextMsg.FromUserName, wxTextMsg.ToUserName, wxTextMsg.CreateTime)

	encryptedMsg, cryptErr := wxcpt.EncryptMsg(replyMsg, timestamp, nonce)
	if cryptErr != nil {
		log.Printf("EncryptMsg Error: %v\n", cryptErr)
		c.String(http.StatusInternalServerError, "encrypt reply message failed")
		return
	}

	c.String(http.StatusOK, string(encryptedMsg))
}
