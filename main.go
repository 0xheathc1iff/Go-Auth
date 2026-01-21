package main

import (
	"fmt"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/crypto/bcrypt"
)

var jwtSecret = []byte("my-super-secret-key-donot-share")

type User struct {
	Username     string
	PasswordHash string
	Role         string
}

// in memory db
var users = map[string]User{}

type UserClaims struct {
	Username string `json:"username"`
	Role     string `json:"role"`
	jwt.RegisteredClaims
}

type LoginStruct struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

type RegisterStruct struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

func main() {
	r := gin.Default()

	r.POST("/login", Login)
	r.POST("/register", Register)

	// Protected Zone
	protected := r.Group("/api")
	protected.Use(JwtAuthMiddleware)
	protected.GET("/profile", func(c *gin.Context) {
		username := c.MustGet("username").(string)
		role := c.MustGet("role").(string)

		c.JSON(200, gin.H{
			"status": "success",
			"user":   username,
			"role":   role,
			"info":   "Server verified this without DB lookup",
		})
	})

	r.Run(":8000")
}

func Register(c *gin.Context) {
	var req RegisterStruct

	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(400, gin.H{"error": "bad request"})
		return
	}

	if _, exists := users[req.Username]; exists {
		c.JSON(409, gin.H{"error": "user already exists"})
		return
	}

	// Hash password bcrypt
	hash, err := bcrypt.GenerateFromPassword(
		[]byte(req.Password),
		bcrypt.DefaultCost,
	)
	if err != nil {
		c.JSON(500, gin.H{"error": "could not hash password"})
		return
	}

	users[req.Username] = User{
		Username:     req.Username,
		PasswordHash: string(hash),
		Role:         "user",
	}

	c.JSON(201, gin.H{"status": "registered"})
}

func Login(c *gin.Context) {
	var creds LoginStruct

	if err := c.ShouldBindJSON(&creds); err != nil {
		c.JSON(400, gin.H{"error": "bad request"})
		return
	}

	user, exists := users[creds.Username]
	if !exists {
		c.JSON(401, gin.H{"error": "Invalid Credentials"})
		return
	}

	// Compare Passwrod
	if err := bcrypt.CompareHashAndPassword(
		[]byte(user.PasswordHash),
		[]byte(creds.Password),
	); err != nil {
		c.JSON(401, gin.H{"error": "Invalid Credentials"})
		return
	}

	// Create JWT Claims
	claims := UserClaims{
		Username: user.Username,
		Role:     user.Role,
		RegisteredClaims: jwt.RegisteredClaims{
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(1 * time.Hour)),
			IssuedAt:  jwt.NewNumericDate(time.Now()),
		},
	}

	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	ss, err := token.SignedString(jwtSecret)
	if err != nil {
		c.JSON(500, gin.H{"error": "could not  sign token"})
		return
	}

	c.JSON(200, gin.H{"token": ss})
}

// JwtAuthMiddleware
func JwtAuthMiddleware(c *gin.Context) {
	// 1. Get Headerfunc(token *jwt.Token) (interface{}, erro
	authHeader := c.GetHeader("Authorization")
	if authHeader == "" {
		c.AbortWithStatusJSON(401, gin.H{"error": "Authorization header required"})
		return
	}

	// 2. Remove "Bearer " prefix
	tokenString := strings.TrimPrefix(authHeader, "Bearer ")
	if tokenString == authHeader {
		c.AbortWithStatusJSON(401, gin.H{"error": "Bearer token required"})
		return
	}

	// 3. Parse & Validation Signature
	token, err := jwt.ParseWithClaims(
		tokenString,
		&UserClaims{},
		func(token *jwt.Token) (interface{}, error) {
			// if _, ok := token.Method.(*jwt.SigningMethodHMAC); !ok {
			if token.Method != jwt.SigningMethodHS256 {
				return nil, fmt.Errorf("unexpected signing method: &v", token.Header["alg"])
			}
			return jwtSecret, nil
		},
	)
	// 4. Check Validity
	if err != nil {
		c.AbortWithStatusJSON(401, gin.H{"error": "Invalid token: " + err.Error()})
		return
	}

	// 5. Extract Data & Set to Context
	if claims, ok := token.Claims.(*UserClaims); ok && token.Valid {
		c.Set("username", claims.Username)
		c.Set("role", claims.Role)
		c.Next()
	} else {
		c.AbortWithStatusJSON(401, gin.H{"error": "Invalid claims"})
	}
}
